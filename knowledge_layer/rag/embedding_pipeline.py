from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import sqlite3
import struct
import time
import urllib.error
import urllib.request
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Protocol
from urllib.parse import urlsplit

from knowledge_layer.rag.storage_layout import initialize_storage, load_storage_config


EMBEDDING_MODEL_ENV = "AI_DOS_EMBEDDING_MODEL"
EMBEDDING_ENDPOINT_ENV = "AI_DOS_EMBEDDING_ENDPOINT"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


class EmbeddingError(RuntimeError):
    pass


class EmbeddingClient(Protocol):
    model: str

    def embed(self, texts: list[str]) -> list[list[float]]: ...


@dataclass
class EmbeddingStats:
    batches: int = 0
    embedded: int = 0
    remaining: int = 0
    dimensions: int = 0


class OllamaEmbeddingClient:
    def __init__(
        self,
        model: str,
        endpoint: str,
        timeout_seconds: float = 120,
        max_retries: int = 3,
    ) -> None:
        normalized_model = str(model or "").strip()
        if not normalized_model or len(normalized_model) > 160:
            raise ValueError("A valid embedding model name is required.")
        parsed = urlsplit(endpoint)
        if parsed.scheme != "http" or parsed.hostname not in LOCAL_HOSTS:
            raise ValueError("Embedding endpoint must be a local HTTP Ollama endpoint.")
        if parsed.path.rstrip("/") != "/api/embed":
            raise ValueError("Embedding endpoint path must be /api/embed.")
        self.model = normalized_model
        self.endpoint = endpoint
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.max_retries = max(1, int(max_retries))

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts or any(not isinstance(text, str) or not text.strip() for text in texts):
            raise ValueError("Embedding input must contain non-empty strings.")
        body = json.dumps(
            {"model": self.model, "input": texts, "truncate": False},
            ensure_ascii=False,
        ).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        last_error: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                with urllib.request.urlopen(
                    request, timeout=self.timeout_seconds
                ) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                vectors = payload.get("embeddings")
                if not isinstance(vectors, list):
                    raise EmbeddingError("Ollama response has no embeddings array.")
                return _validate_vectors(vectors, len(texts))
            except (
                OSError,
                ValueError,
                json.JSONDecodeError,
                urllib.error.HTTPError,
                urllib.error.URLError,
            ) as error:
                last_error = error
                if attempt + 1 < self.max_retries:
                    time.sleep(min(2 ** attempt, 8))
        raise EmbeddingError(
            f"Cannot create embeddings with Ollama model {self.model}."
        ) from last_error


def _validate_vectors(vectors: Any, expected_count: int) -> list[list[float]]:
    if not isinstance(vectors, list) or len(vectors) != expected_count:
        raise EmbeddingError("Embedding count does not match input count.")
    normalized: list[list[float]] = []
    dimensions = 0
    for vector in vectors:
        if not isinstance(vector, list) or not vector:
            raise EmbeddingError("Embedding vector must be a non-empty array.")
        converted = [float(value) for value in vector]
        if not all(math.isfinite(value) for value in converted):
            raise EmbeddingError("Embedding vector contains a non-finite value.")
        if not dimensions:
            dimensions = len(converted)
        elif len(converted) != dimensions:
            raise EmbeddingError("Embedding vectors have inconsistent dimensions.")
        normalized.append(converted)
    return normalized


def _pack_vector(vector: list[float]) -> bytes:
    return struct.pack(f"<{len(vector)}f", *vector)


def _verify_item_integrity(items: Iterable[dict[str, str]]) -> None:
    for item in items:
        text = item.get("text")
        expected_hash = str(item.get("text_sha256", "")).lower()
        if not isinstance(text, str) or len(expected_hash) != 64:
            raise EmbeddingError("Approved chunk integrity metadata is invalid.")
        actual_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual_hash, expected_hash):
            raise EmbeddingError("Approved chunk integrity mismatch.")


class EmbeddingStore:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=30)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS embeddings (
                    chunk_id TEXT NOT NULL,
                    model TEXT NOT NULL,
                    dimensions INTEGER NOT NULL,
                    vector_blob BLOB NOT NULL,
                    text_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (chunk_id, model),
                    FOREIGN KEY (chunk_id) REFERENCES chunks(chunk_id)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_embeddings_model ON embeddings(model)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS embedding_models (
                    model TEXT PRIMARY KEY,
                    dimensions INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            violations = connection.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise EmbeddingError(
                    "Embedding database contains orphaned foreign-key rows."
                )
            connection.commit()

    def pending(self, model: str, limit: int) -> list[dict[str, str]]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT c.chunk_id, c.text, c.text_sha256
                FROM chunks AS c
                LEFT JOIN embeddings AS e
                  ON e.chunk_id = c.chunk_id AND e.model = ?
                 AND e.text_sha256 = c.text_sha256
                WHERE c.status = 'ALLOWED' AND c.text IS NOT NULL
                  AND e.chunk_id IS NULL
                ORDER BY c.relative_path, c.chunk_index
                LIMIT ?
                """,
                (model, int(limit)),
            ).fetchall()
        return [
            {"chunk_id": row[0], "text": row[1], "text_sha256": row[2]}
            for row in rows
        ]

    def save_batch(
        self,
        model: str,
        items: list[dict[str, str]],
        vectors: list[list[float]],
    ) -> int:
        _verify_item_integrity(items)
        validated = _validate_vectors(vectors, len(items))
        dimensions = len(validated[0])
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT dimensions FROM embedding_models WHERE model = ?",
                (model,),
            ).fetchone()
            if existing and int(existing[0]) != dimensions:
                connection.rollback()
                raise EmbeddingError(
                    "Embedding dimensions changed for the configured model."
                )
            connection.execute(
                "INSERT OR IGNORE INTO embedding_models "
                "(model, dimensions, created_at) VALUES (?, ?, ?)",
                (model, dimensions, timestamp),
            )
            for item, vector in zip(items, validated):
                connection.execute(
                    """
                    INSERT INTO embeddings (
                        chunk_id, model, dimensions, vector_blob,
                        text_sha256, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chunk_id, model) DO UPDATE SET
                        dimensions = excluded.dimensions,
                        vector_blob = excluded.vector_blob,
                        text_sha256 = excluded.text_sha256,
                        created_at = excluded.created_at
                    """,
                    (
                        item["chunk_id"], model, dimensions,
                        sqlite3.Binary(_pack_vector(vector)),
                        item["text_sha256"], timestamp,
                    ),
                )
            connection.commit()
        return dimensions

    def remaining(self, model: str) -> int:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) FROM chunks AS c
                LEFT JOIN embeddings AS e
                  ON e.chunk_id = c.chunk_id AND e.model = ?
                 AND e.text_sha256 = c.text_sha256
                WHERE c.status = 'ALLOWED' AND e.chunk_id IS NULL
                """,
                (model,),
            ).fetchone()
        return int(row[0])


class BatchEmbeddingPipeline:
    def __init__(
        self,
        explicit_root: str | Path | None = None,
        client: EmbeddingClient | None = None,
        batch_size: int | None = None,
    ) -> None:
        self.root = initialize_storage(explicit_root)
        config = load_storage_config()["embedding"]
        model = os.environ.get(EMBEDDING_MODEL_ENV, "").strip() or str(
            config["model"]
        )
        endpoint = os.environ.get(EMBEDDING_ENDPOINT_ENV, "").strip() or str(
            config["endpoint"]
        )
        self.client = client or OllamaEmbeddingClient(
            model=model,
            endpoint=endpoint,
            timeout_seconds=float(config["timeout_seconds"]),
            max_retries=int(config["max_retries"]),
        )
        self.batch_size = max(1, min(int(batch_size or config["batch_size"]), 256))
        database_path = self.root / "normalized" / "approved_chunks.db"
        if not database_path.is_file():
            raise EmbeddingError("Approved chunk database is missing; run guarded ingestion first.")
        self.store = EmbeddingStore(database_path)

    def run(self, max_chunks: int = 0) -> EmbeddingStats:
        stats = EmbeddingStats()
        budget = max(0, int(max_chunks))
        while True:
            limit = self.batch_size
            if budget:
                remaining_budget = budget - stats.embedded
                if remaining_budget <= 0:
                    break
                limit = min(limit, remaining_budget)
            items = self.store.pending(self.client.model, limit)
            if not items:
                break
            _verify_item_integrity(items)
            vectors = self.client.embed([item["text"] for item in items])
            stats.dimensions = self.store.save_batch(self.client.model, items, vectors)
            stats.batches += 1
            stats.embedded += len(items)
        stats.remaining = self.store.remaining(self.client.model)
        return stats
