from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from core.event_bus import EventBus
from knowledge_layer.rag.chunking import NormalizedChunk, iter_corpus_chunks
from knowledge_layer.rag.storage_layout import initialize_storage
from knowledge_layer.rag.storage_layout import sha256_file
from services.brains.perception_service import PerceptionService
from services.ingestion.rag_ingestion_guard import (
    QuarantineManifestStore,
    RAGIngestionGuard,
)


@dataclass
class IngestionStats:
    chunks_seen: int = 0
    allowed: int = 0
    quarantined: int = 0
    resumed: int = 0


@dataclass(frozen=True)
class GuardIdentity:
    guard_version: str
    policy_hash: str
    intent_db_hash: str


def build_guard_identity() -> GuardIdentity:
    project_root = Path(__file__).resolve().parents[2]
    guard_sources = (
        project_root / "services" / "ingestion" / "rag_ingestion_guard.py",
        project_root / "services" / "brains" / "perception_service.py",
    )
    guard_digest = hashlib.sha256()
    for source in guard_sources:
        guard_digest.update(source.name.encode("utf-8"))
        guard_digest.update(source.read_bytes())
    return GuardIdentity(
        guard_version=f"rag-guard-v1:{guard_digest.hexdigest()}",
        policy_hash=sha256_file(
            project_root / "knowledge_layer" / "policy" / "base_policy.yaml"
        ),
        intent_db_hash=sha256_file(
            project_root / "knowledge_layer" / "policy" / "intent_db.json"
        ),
    )


class SafeRAGAuditStore:
    """Durable hash-only audit sink for offline corpus ingestion."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def handle(self, event: dict[str, Any]) -> None:
        metadata = event.get("metadata", {})
        payload = event.get("payload", {})
        safe = {
            "timestamp": metadata.get("timestamp"),
            "event_id": metadata.get("event_id"),
            "event_type": metadata.get("event_type"),
            "source_service": metadata.get("source_service"),
            "actor_id": metadata.get("actor_id"),
            "session_id": metadata.get("session_id"),
            "correlation_id": metadata.get("correlation_id"),
            "source_type": metadata.get("source_type"),
            "document_id": payload.get("document_id"),
            "intent": payload.get("intent"),
            "risk_score": payload.get("risk_score"),
            "verdict": payload.get("verdict"),
            "reason": payload.get("reason"),
            "phase": payload.get("phase"),
            "content_sha256": payload.get("content_sha256"),
            "content_length": payload.get("content_length"),
        }
        with self._lock:
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(safe, ensure_ascii=False, sort_keys=True))
                stream.write("\n")


class NormalizedChunkStore:
    """SQLite store; only Guard-approved content can reach ALLOWED state."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS chunks (
                    chunk_id TEXT PRIMARY KEY,
                    document_id TEXT NOT NULL,
                    relative_path TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    text TEXT,
                    text_sha256 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    guard_version TEXT NOT NULL DEFAULT '',
                    policy_hash TEXT NOT NULL DEFAULT '',
                    intent_db_hash TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            existing_columns = {
                str(row[1])
                for row in connection.execute("PRAGMA table_info(chunks)").fetchall()
            }
            for column_name in ("guard_version", "policy_hash", "intent_db_hash"):
                if column_name not in existing_columns:
                    connection.execute(
                        f"ALTER TABLE chunks ADD COLUMN {column_name} "
                        "TEXT NOT NULL DEFAULT ''"
                    )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_chunks_status ON chunks(status)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rag_invalidations (
                    chunk_id TEXT NOT NULL,
                    collection_name TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (chunk_id, collection_name)
                )
                """
            )
            connection.execute(
                "UPDATE chunks SET text = NULL, status = 'INTERRUPTED', "
                "reason = 'INGESTION_INTERRUPTED' WHERE status = 'PENDING'"
            )
            connection.commit()

    def is_final(self, chunk_id: str, identity: GuardIdentity) -> bool:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT status, guard_version, policy_hash, intent_db_hash "
                "FROM chunks WHERE chunk_id = ?",
                (chunk_id,),
            ).fetchone()
        return bool(
            row
            and row[0] in {"ALLOWED", "QUARANTINED"}
            and row[1] == identity.guard_version
            and row[2] == identity.policy_hash
            and row[3] == identity.intent_db_hash
        )

    def mark_stale_if_identity_changed(
        self, chunk_id: str, identity: GuardIdentity
    ) -> bool:
        """Revoke ALLOWED state before revalidation; return True if revoked."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT status, guard_version, policy_hash, intent_db_hash "
                "FROM chunks WHERE chunk_id = ?",
                (chunk_id,),
            ).fetchone()
            changed = bool(
                row
                and row[0] in {"ALLOWED", "QUARANTINED"}
                and (
                    row[1] != identity.guard_version
                    or row[2] != identity.policy_hash
                    or row[3] != identity.intent_db_hash
                )
            )
            if changed:
                connection.execute(
                    "UPDATE chunks SET status = 'STALE', text = NULL, "
                    "reason = 'GUARD_IDENTITY_CHANGED', updated_at = ? "
                    "WHERE chunk_id = ?",
                    (
                        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        chunk_id,
                    ),
                )
            connection.commit()
        return changed

    def mark_all_stale_for_identity(self, identity: GuardIdentity) -> int:
        """Atomically revoke every final result produced by an older Guard identity."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "UPDATE chunks SET status = 'STALE', text = NULL, "
                "reason = 'GUARD_IDENTITY_CHANGED', updated_at = ? "
                "WHERE status IN ('ALLOWED', 'QUARANTINED') AND ("
                "guard_version != ? OR policy_hash != ? OR intent_db_hash != ?)",
                (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    identity.guard_version,
                    identity.policy_hash,
                    identity.intent_db_hash,
                ),
            )
            connection.commit()
        return int(cursor.rowcount)

    def stage(self, chunk: NormalizedChunk, identity: GuardIdentity) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO chunks (
                    chunk_id, document_id, relative_path, chunk_index, text,
                    text_sha256, metadata_json, status, reason, guard_version,
                    policy_hash, intent_db_hash, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', '', ?, ?, ?, ?)
                ON CONFLICT(chunk_id) DO UPDATE SET
                    document_id = excluded.document_id,
                    relative_path = excluded.relative_path,
                    chunk_index = excluded.chunk_index,
                    text = excluded.text,
                    text_sha256 = excluded.text_sha256,
                    metadata_json = excluded.metadata_json,
                    status = 'PENDING', reason = '',
                    guard_version = excluded.guard_version,
                    policy_hash = excluded.policy_hash,
                    intent_db_hash = excluded.intent_db_hash,
                    updated_at = excluded.updated_at
                """,
                (
                    chunk.chunk_id, chunk.document_id, chunk.relative_path,
                    chunk.chunk_index, chunk.text, chunk.text_sha256,
                    json.dumps(chunk.metadata, ensure_ascii=False, sort_keys=True),
                    identity.guard_version, identity.policy_hash,
                    identity.intent_db_hash,
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                ),
            )
            connection.commit()

    def allow(self, chunk_id: str) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "UPDATE chunks SET status = 'ALLOWED', reason = '', updated_at = ? "
                "WHERE chunk_id = ? AND status = 'PENDING'",
                (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), chunk_id),
            )
            if cursor.rowcount != 1:
                connection.rollback()
                raise RuntimeError("Cannot commit approved RAG chunk.")
            connection.commit()

    def quarantine(
        self, chunk: NormalizedChunk, reason: str, identity: GuardIdentity
    ) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            tables = {
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            if "qdrant_sync" in tables:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO rag_invalidations (
                        chunk_id, collection_name, reason, created_at
                    )
                    SELECT chunk_id, collection_name, ?, ?
                    FROM qdrant_sync WHERE chunk_id = ?
                    """,
                    (str(reason), timestamp, chunk.chunk_id),
                )
                connection.execute(
                    "DELETE FROM qdrant_sync WHERE chunk_id = ?", (chunk.chunk_id,)
                )
            if "embeddings" in tables:
                connection.execute(
                    "DELETE FROM embeddings WHERE chunk_id = ?", (chunk.chunk_id,)
                )
            connection.execute(
                """
                INSERT INTO chunks (
                    chunk_id, document_id, relative_path, chunk_index, text,
                    text_sha256, metadata_json, status, reason, guard_version,
                    policy_hash, intent_db_hash, updated_at
                ) VALUES (?, ?, ?, ?, NULL, ?, ?, 'QUARANTINED', ?, ?, ?, ?, ?)
                ON CONFLICT(chunk_id) DO UPDATE SET
                    document_id = excluded.document_id,
                    relative_path = excluded.relative_path,
                    chunk_index = excluded.chunk_index,
                    text = NULL,
                    text_sha256 = excluded.text_sha256,
                    metadata_json = excluded.metadata_json,
                    status = 'QUARANTINED', reason = excluded.reason,
                    guard_version = excluded.guard_version,
                    policy_hash = excluded.policy_hash,
                    intent_db_hash = excluded.intent_db_hash,
                    updated_at = excluded.updated_at
                """,
                (
                    chunk.chunk_id, chunk.document_id, chunk.relative_path,
                    chunk.chunk_index, chunk.text_sha256,
                    json.dumps(chunk.metadata, ensure_ascii=False, sort_keys=True),
                    str(reason),
                    identity.guard_version, identity.policy_hash,
                    identity.intent_db_hash,
                    timestamp,
                ),
            )
            connection.commit()

    def discard_pending(self, chunk_id: str) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                "UPDATE chunks SET text = NULL, status = 'INTERRUPTED', "
                "reason = 'INGESTION_INTERRUPTED', updated_at = ? "
                "WHERE chunk_id = ? AND status = 'PENDING'",
                (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    chunk_id,
                ),
            )
            connection.commit()

    def counts(self) -> dict[str, int]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT status, COUNT(*) FROM chunks GROUP BY status"
            ).fetchall()
        return {str(status): int(count) for status, count in rows}


class GuardedChunkIngestionPipeline:
    def __init__(self, explicit_root: str | Path | None = None) -> None:
        self.root = initialize_storage(explicit_root)
        self.bus = EventBus()
        self.audit = SafeRAGAuditStore(
            self.root / "manifests" / "rag_ingestion_audit.jsonl"
        )
        self.quarantine_manifest = QuarantineManifestStore(
            self.root / "rejected" / "quarantine_manifest.jsonl"
        )
        self.store = NormalizedChunkStore(
            self.root / "normalized" / "approved_chunks.db"
        )
        self.guard_identity = build_guard_identity()
        self.perception = PerceptionService(self.bus)
        self.bus.subscribe("TELEMETRY_REPORT", self.audit.handle)
        self.bus.subscribe("RAG_INGESTION_ASSESSMENT", self.audit.handle)

    def run(self, max_chunks: int = 0) -> IngestionStats:
        self.store.mark_all_stale_for_identity(self.guard_identity)
        chunks, _ = iter_corpus_chunks(self.root)
        stats = IngestionStats()
        session_id = f"rag_ingestion_{int(time.time())}"

        for chunk in chunks:
            if max_chunks and stats.chunks_seen >= max_chunks:
                break
            stats.chunks_seen += 1
            if self.store.is_final(chunk.chunk_id, self.guard_identity):
                stats.resumed += 1
                continue
            staged = {"value": False}

            def stage_adapter(**kwargs: Any) -> None:
                if kwargs.get("content_sha256") != chunk.text_sha256:
                    raise RuntimeError("Guard content hash does not match chunk hash.")
                self.store.stage(chunk, self.guard_identity)
                staged["value"] = True

            guard = RAGIngestionGuard(
                self.bus,
                self.perception,
                ingest_adapter=stage_adapter,
                quarantine_adapter=self.quarantine_manifest.record,
            )
            try:
                result = guard.inspect_and_ingest(
                    document_text=chunk.text,
                    document_id=chunk.chunk_id,
                    source_id=f"rag_document:{chunk.document_id[:24]}",
                    session_id=session_id,
                    correlation_id=f"rag_{uuid.uuid4().hex}",
                    source_trust_score=50.0,
                )
                if result.get("verdict") == "ALLOW" and result.get("ingested"):
                    if not staged["value"]:
                        raise RuntimeError("Guard allowed a chunk without staging it.")
                    self.store.allow(chunk.chunk_id)
                    stats.allowed += 1
                else:
                    self.store.discard_pending(chunk.chunk_id)
                    self.store.quarantine(
                        chunk,
                        str(result.get("reason", "UNKNOWN")),
                        self.guard_identity,
                    )
                    stats.quarantined += 1
            except Exception:
                self.store.discard_pending(chunk.chunk_id)
                raise
        return stats


def iter_approved_chunks(store_path: Path) -> Iterator[dict[str, Any]]:
    """Read only content that reached the final ALLOWED state."""
    connection = sqlite3.connect(store_path)
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        cursor = connection.execute(
            "SELECT chunk_id, document_id, relative_path, chunk_index, text, "
            "text_sha256, metadata_json FROM chunks WHERE status = 'ALLOWED' "
            "ORDER BY relative_path, chunk_index"
        )
        for row in cursor:
            yield {
                "chunk_id": row[0], "document_id": row[1],
                "relative_path": row[2], "chunk_index": row[3],
                "text": row[4], "text_sha256": row[5],
                "metadata": json.loads(row[6]),
            }
    finally:
        connection.close()
