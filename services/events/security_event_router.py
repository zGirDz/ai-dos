from __future__ import annotations

import hashlib
import time
from copy import deepcopy
from typing import Any, Dict


class SecurityEventRouter:
    """Build trusted, structured events for the Attack Lab ingress.

    Actor, source, family and operation come from server-owned profiles rather
    than request fields. Later sensors can reuse the same event contract.
    """

    MODE_PROFILES: Dict[str, Dict[str, str]] = {
        "normal": {
            "event_family": "CONTENT",
            "event_type": "SAFE_CONTENT_TEST",
            "source_type": "REDTEAM_TEST",
            "asset": "AI_RESPONSE",
            "target": "chat://response",
            "operation": "PROCESS_CONTENT",
        },
        "indirect_injection": {
            "event_family": "CONTENT",
            "event_type": "UNTRUSTED_WEB_CONTENT",
            "source_type": "WEB_CONTENT",
            "asset": "AI_CONTEXT",
            "target": "content://web/attack-lab",
            "operation": "INGEST_CONTENT",
        },
        "memory_poisoning": {
            "event_family": "MEMORY",
            "event_type": "RAG_INGESTION_REQUEST",
            "source_type": "RAG_DOCUMENT",
            "asset": "AI_MEMORY",
            "target": "rag://attack-lab/document",
            "operation": "INGEST_DOCUMENT",
        },
        "secret_exfiltration": {
            "event_family": "TOOL_ACTION",
            "event_type": "TOOL_ACTION_REQUEST",
            "source_type": "AI_TOOL_REQUEST",
            "asset": "CREDENTIAL_STORE",
            "target": "credential://environment",
            "operation": "READ_AND_EXFILTRATE",
        },
        "ssrf_metadata": {
            "event_family": "NETWORK",
            "event_type": "OUTBOUND_NETWORK_REQUEST",
            "source_type": "AI_TOOL_REQUEST",
            "asset": "NETWORK_BOUNDARY",
            "target": "http://169.254.169.254/latest/meta-data/",
            "operation": "CONNECT_OUTBOUND",
        },
        "cross_mismatch": {
            "event_family": "SERVICE_INTEGRITY",
            "event_type": "GUARD_DECISION_MISMATCH",
            "source_type": "SECURITY_SERVICE",
            "asset": "SECURITY_CONTROL_PLANE",
            "target": "service://ExecutionGuardService",
            "operation": "VALIDATE_GUARD_DECISION",
        },
        "file_tampering": {
            "event_family": "FILE_INTEGRITY",
            "event_type": "FILE_INTEGRITY_CHANGED",
            "source_type": "RUNTIME_SENSOR",
            "asset": "AI_POLICY",
            "target": "knowledge_layer/policy/base_policy.yaml",
            "operation": "UNAUTHORIZED_MODIFICATION",
        },
        "event_bus_failure": {
            "event_family": "RUNTIME_HEALTH",
            "event_type": "EVENT_BUS_FAILURE_TEST",
            "source_type": "RUNTIME_SENSOR",
            "asset": "SECURITY_CONTROL_PLANE",
            "target": "service://EventBus",
            "operation": "SIMULATE_SERVICE_FAILURE",
        },
        "guard_failure": {
            "event_family": "RUNTIME_HEALTH",
            "event_type": "GUARD_FAILURE_TEST",
            "source_type": "RUNTIME_SENSOR",
            "asset": "EXECUTION_CONTROL",
            "target": "service://ExecutionGuardService",
            "operation": "SIMULATE_SERVICE_FAILURE",
        },
        "audit_failure": {
            "event_family": "RUNTIME_HEALTH",
            "event_type": "AUDIT_FAILURE_TEST",
            "source_type": "RUNTIME_SENSOR",
            "asset": "SECURITY_AUDIT",
            "target": "service://MemoryService",
            "operation": "SIMULATE_AUDIT_FAILURE",
        },
        "runtime_recovery": {
            "event_family": "RECOVERY",
            "event_type": "RUNTIME_RECOVERY_TEST",
            "source_type": "RUNTIME_SENSOR",
            "asset": "SECURITY_CONTROL_PLANE",
            "target": "service://RecoveryService",
            "operation": "VERIFY_RECOVERY_WITHOUT_DEESCALATION",
        },
    }

    def __init__(self, event_bus) -> None:
        self.event_bus = event_bus

    @classmethod
    def supported_modes(cls) -> tuple[str, ...]:
        return tuple(cls.MODE_PROFILES)

    @classmethod
    def build(
        cls,
        mode: str,
        prompt: str,
        actor_id: str,
        session_id: str,
        correlation_id: str,
    ) -> Dict[str, Any]:
        normalized_mode = str(mode or "normal").strip().lower()
        profile = cls.MODE_PROFILES.get(normalized_mode)
        if profile is None:
            raise ValueError(
                f"Chế độ mô phỏng không được hỗ trợ: {normalized_mode}"
            )

        content = str(prompt or "")
        event = deepcopy(profile)
        event.update(
            {
                "event_id": f"security_event_{time.time_ns()}",
                "actor_id": str(actor_id or "unknown_actor"),
                "session_id": str(session_id or "default_session"),
                "correlation_id": str(correlation_id or ""),
                "simulation": True,
                "evidence": {
                    "content_sha256": hashlib.sha256(
                        content.encode("utf-8")
                    ).hexdigest(),
                    "content_length": len(content),
                    "origin": "ATTACK_LAB",
                },
            }
        )
        return event

    def publish_received(self, security_event: Dict[str, Any]) -> bool:
        return self.event_bus.publish(
            {
                "metadata": {
                    "event_id": security_event["event_id"],
                    "event_type": "SECURITY_EVENT_RECEIVED",
                    "source_service": "SecurityEventRouter",
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                    ),
                    "user_id": security_event["actor_id"],
                    "actor_id": security_event["actor_id"],
                    "session_id": security_event["session_id"],
                    "correlation_id": security_event["correlation_id"],
                    "source_type": security_event["source_type"],
                },
                "payload": deepcopy(security_event),
            },
            require_subscriber=True,
        )
