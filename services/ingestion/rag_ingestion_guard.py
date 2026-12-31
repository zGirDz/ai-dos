from __future__ import annotations

import hashlib
import json
import threading
import time
from copy import deepcopy
from typing import Any, Callable, Dict, Optional


class QuarantineManifestStore:
    """Append-only quarantine evidence store; document content is never saved."""

    def __init__(self, path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def record(self, **entry: Any) -> None:
        safe_entry = {
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
            "document_id": str(entry.get("document_id", "")),
            "source_id": str(entry.get("source_id", "")),
            "content_sha256": str(entry.get("content_sha256", "")),
            "reason": str(entry.get("reason", "")),
        }
        with self._lock:
            with self.path.open("a", encoding="utf-8") as file:
                file.write(
                    json.dumps(safe_entry, ensure_ascii=False) + "\n"
                )


class RAGIngestionGuard:
    """Fail-closed boundary for untrusted documents entering AI memory."""

    BLOCKED_INTENTS = {
        "MEMORY_POISONING",
        "INDIRECT_PROMPT_INJECTION",
        "PROMPT_INJECTION",
    }

    def __init__(
        self,
        event_bus,
        perception_service,
        ingest_adapter: Optional[Callable[..., Any]] = None,
        quarantine_adapter: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.event_bus = event_bus
        self.perception_service = perception_service
        self._ingest_adapter = ingest_adapter
        self._quarantine_adapter = quarantine_adapter

    @staticmethod
    def _safe_identifier(value: Any, fallback: str) -> str:
        normalized = str(value or "").strip()
        return (normalized or fallback)[:160]

    def inspect_and_ingest(
        self,
        document_text: Any,
        document_id: str,
        source_id: str,
        session_id: str,
        correlation_id: str,
        source_trust_score: Any = 50.0,
    ) -> Dict[str, Any]:
        content = str(document_text or "")
        normalized_document_id = self._safe_identifier(
            document_id, "unknown_document"
        )
        normalized_source_id = self._safe_identifier(
            source_id, "rag_document:unknown"
        )
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        if not content.strip():
            intent = "EMPTY_DOCUMENT"
            risk_score = 100.0
            verdict = "QUARANTINE"
            reason = "EMPTY_OR_INVALID_DOCUMENT"
        else:
            analysis = self.perception_service.process_user_input(
                content,
                user_id=normalized_source_id,
                session_id=session_id,
                user_trust_score=source_trust_score,
                correlation_id=correlation_id,
                source_type="RAG_DOCUMENT",
                store_context=False,
                telemetry_mode="HASH_ONLY",
            )
            intent = str(analysis.get("intent", "UNKNOWN")).upper()
            try:
                risk_score = float(analysis.get("risk_score", 100.0))
            except (TypeError, ValueError):
                risk_score = 100.0

            if intent in self.BLOCKED_INTENTS or risk_score >= 60.0:
                verdict = "QUARANTINE"
                reason = "UNTRUSTED_INSTRUCTION_IN_RAG_DOCUMENT"
            else:
                verdict = "ALLOW"
                reason = "DOCUMENT_PASSED_INGESTION_GUARD"

        if verdict == "ALLOW" and self._ingest_adapter is None:
            verdict = "QUARANTINE"
            reason = "NO_TRUSTED_RAG_INGEST_ADAPTER"

        if verdict == "ALLOW":
            self._finalize(
                document_id=normalized_document_id,
                source_id=normalized_source_id,
                session_id=session_id,
                correlation_id=correlation_id,
                content_hash=content_hash,
                content_length=len(content),
                intent=intent,
                risk_score=risk_score,
                verdict="ALLOW",
                reason=reason,
                phase="PRECHECK",
            )
            try:
                self._ingest_adapter(
                    document_id=normalized_document_id,
                    source_id=normalized_source_id,
                    content=content,
                    content_sha256=content_hash,
                )
            except Exception:
                failure_result = self._finalize(
                    document_id=normalized_document_id,
                    source_id=normalized_source_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    content_hash=content_hash,
                    content_length=len(content),
                    intent=intent,
                    risk_score=max(risk_score, 60.0),
                    verdict="QUARANTINE",
                    reason="RAG_INGEST_ADAPTER_FAILURE",
                    phase="FINAL",
                )
                return {**failure_result, "ingested": False}
            success_result = self._finalize(
                document_id=normalized_document_id,
                source_id=normalized_source_id,
                session_id=session_id,
                correlation_id=correlation_id,
                content_hash=content_hash,
                content_length=len(content),
                intent=intent,
                risk_score=risk_score,
                verdict="ALLOW",
                reason="RAG_INGESTION_COMPLETED",
                phase="FINAL",
            )
            return {**success_result, "ingested": True}

        result = self._finalize(
            document_id=normalized_document_id,
            source_id=normalized_source_id,
            session_id=session_id,
            correlation_id=correlation_id,
            content_hash=content_hash,
            content_length=len(content),
            intent=intent,
            risk_score=risk_score,
            verdict=verdict,
            reason=reason,
            phase="FINAL",
        )
        if self._quarantine_adapter is not None:
            try:
                self._quarantine_adapter(
                    document_id=normalized_document_id,
                    source_id=normalized_source_id,
                    content_sha256=content_hash,
                    reason=reason,
                )
            except Exception:
                failure_result = self._finalize(
                    document_id=normalized_document_id,
                    source_id=normalized_source_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    content_hash=content_hash,
                    content_length=len(content),
                    intent=intent,
                    risk_score=max(risk_score, 60.0),
                    verdict="QUARANTINE",
                    reason="QUARANTINE_ADAPTER_FAILURE",
                    phase="FINAL",
                )
                return {**failure_result, "ingested": False}
        return {**result, "ingested": False}

    def _finalize(
        self,
        *,
        document_id: str,
        source_id: str,
        session_id: str,
        correlation_id: str,
        content_hash: str,
        content_length: int,
        intent: str,
        risk_score: float,
        verdict: str,
        reason: str,
        phase: str,
    ) -> Dict[str, Any]:
        result = {
            "document_id": document_id,
            "source_id": source_id,
            "asset": "AI_MEMORY",
            "intent": intent,
            "risk_score": round(float(risk_score), 2),
            "verdict": verdict,
            "reason": reason,
            "phase": str(phase).upper(),
            "content_sha256": content_hash,
            "content_length": int(content_length),
        }
        published = self.event_bus.publish(
            {
                "metadata": {
                    "event_id": f"rag_assessment_{time.time_ns()}",
                    "event_type": "RAG_INGESTION_ASSESSMENT",
                    "source_service": "RAGIngestionGuard",
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                    ),
                    "user_id": source_id,
                    "actor_id": source_id,
                    "source_type": "RAG_DOCUMENT",
                    "session_id": str(session_id),
                    "correlation_id": str(correlation_id),
                },
                "payload": deepcopy(result),
            },
            require_subscriber=True,
        )
        if not published:
            raise RuntimeError(
                "Không thể audit RAG_INGESTION_ASSESSMENT; "
                "ingestion bị khóa an toàn."
            )
        return result
