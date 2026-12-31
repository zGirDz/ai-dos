from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from knowledge_layer.rag.embedding_pipeline import (
    EMBEDDING_MODEL_ENV,
    LOCAL_HOSTS,
    OllamaEmbeddingClient,
)
from knowledge_layer.rag.guarded_ingestion_pipeline import build_guard_identity
from knowledge_layer.rag.storage_layout import (
    initialize_storage,
    load_or_create_corpus_identity,
    load_storage_config,
)


QDRANT_ENDPOINT_ENV = "AI_DOS_QDRANT_ENDPOINT"


class QdrantError(RuntimeError):
    pass


@dataclass
class QdrantSyncStats:
    collection: str
    uploaded: int = 0
    deleted: int = 0
    batches: int = 0
    remaining: int = 0


class QdrantRestClient:
    def __init__(self, endpoint: str, timeout_seconds: float = 60) -> None:
        parsed = urlsplit(str(endpoint).rstrip("/"))
        if parsed.scheme != "http" or parsed.hostname not in LOCAL_HOSTS:
            raise ValueError("Qdrant endpoint must be local HTTP.")
        if parsed.path not in {"", "/"}:
            raise ValueError("Qdrant endpoint must not contain an API path.")
        self.endpoint = str(endpoint).rstrip("/")
        self.timeout_seconds = max(1.0, float(timeout_seconds))

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        allow_not_found: bool = False,
    ) -> dict[str, Any] | None:
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"{self.endpoint}{path}",
            data=body,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            if allow_not_found and error.code == 404:
                return None
            detail = error.read().decode("utf-8", errors="replace")[:500]
            raise QdrantError(f"Qdrant HTTP {error.code}: {detail}") from error
        except (OSError, urllib.error.URLError) as error:
            raise QdrantError("Cannot connect to local Qdrant.") from error
        if not raw:
            return {}
        try:
            response_payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise QdrantError("Qdrant returned invalid JSON.") from error
        if not isinstance(response_payload, dict):
            raise QdrantError("Qdrant response must be an object.")
        return response_payload

    @staticmethod
    def _collection_path(collection: str) -> str:
        return urllib.parse.quote(collection, safe="")

    def collection_info(self, collection: str) -> dict[str, Any] | None:
        return self._request(
            "GET",
            f"/collections/{self._collection_path(collection)}",
            allow_not_found=True,
        )

    def create_collection(self, collection: str, dimensions: int) -> None:
        self._request(
            "PUT",
            f"/collections/{self._collection_path(collection)}",
            {
                "vectors": {
                    "size": int(dimensions),
                    "distance": "Cosine",
                    "on_disk": True,
                },
                "on_disk_payload": True,
                "hnsw_config": {"on_disk": True},
            },
        )
        for field in ("corpus_id", "document_id", "extension", "model"):
            self._request(
                "PUT",
                f"/collections/{self._collection_path(collection)}/index",
                {"field_name": field, "field_schema": "keyword"},
            )

    def upsert(self, collection: str, points: list[dict[str, Any]]) -> None:
        self._request(
            "PUT",
            f"/collections/{self._collection_path(collection)}/points?wait=true",
            {"points": points},
        )

    def delete_points(self, collection: str, point_ids: list[str]) -> None:
        if not point_ids:
            return
        self._request(
            "POST",
            f"/collections/{self._collection_path(collection)}/points/delete?wait=true",
            {"points": point_ids},
            allow_not_found=True,
        )

    def query(
        self,
        collection: str,
        vector: list[float],
        limit: int,
        score_threshold: float,
        filters: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        allowed_filter_fields = {"corpus_id", "document_id", "extension", "model"}
        if any(key not in allowed_filter_fields for key in (filters or {})):
            raise ValueError("Unsupported Qdrant payload filter field.")
        conditions = [
            {"key": key, "match": {"value": value}}
            for key, value in (filters or {}).items()
        ]
        body: dict[str, Any] = {
            "query": vector,
            "limit": max(1, min(int(limit), 50)),
            "score_threshold": float(score_threshold),
            "with_payload": True,
            "with_vector": False,
        }
        if conditions:
            body["filter"] = {"must": conditions}
        response = self._request(
            "POST",
            f"/collections/{self._collection_path(collection)}/points/query",
            body,
        ) or {}
        result = response.get("result", [])
        if isinstance(result, dict):
            result = result.get("points", [])
        if not isinstance(result, list):
            raise QdrantError("Qdrant query result is invalid.")
        return [item for item in result if isinstance(item, dict)]


def _unpack_vector(blob: bytes, dimensions: int) -> list[float]:
    expected = int(dimensions) * 4
    if len(blob) != expected:
        raise QdrantError("Stored embedding byte length is invalid.")
    vector = list(struct.unpack(f"<{dimensions}f", blob))
    if not all(math.isfinite(value) for value in vector):
        raise QdrantError("Stored embedding contains a non-finite value.")
    return vector


def _point_id(chunk_id: str) -> str:
    try:
        return str(uuid.UUID(bytes=bytes.fromhex(chunk_id)[:16]))
    except (ValueError, TypeError) as error:
        raise QdrantError("Chunk ID cannot be converted to a Qdrant UUID.") from error


def _verify_payload_integrity(item: dict[str, Any]) -> None:
    text = item.get("text")
    expected_hash = str(item.get("text_sha256", "")).lower()
    if not isinstance(text, str) or len(expected_hash) != 64:
        raise QdrantError("Approved Qdrant payload integrity metadata is invalid.")
    actual_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_hash, expected_hash):
        raise QdrantError("Approved Qdrant payload integrity mismatch.")


def _collection_name(
    prefix: str,
    corpus_id: str,
    model: str,
    dimensions: int,
) -> str:
    safe_model = re.sub(r"[^a-z0-9_-]+", "_", model.lower()).strip("_")
    safe_prefix = re.sub(r"[^a-z0-9_-]+", "_", prefix.lower()).strip("_")
    safe_corpus = re.sub(r"[^a-f0-9]+", "", corpus_id.lower())
    if len(safe_corpus) != 32:
        raise QdrantError("Corpus ID is invalid for Qdrant collection isolation.")
    # Keep corpus identity near the front so truncation can never erase isolation.
    base = f"{safe_prefix}_{safe_corpus}_{safe_model}_{int(dimensions)}"
    if len(base) <= 200:
        return base
    model_digest = hashlib.sha256(model.encode("utf-8")).hexdigest()[:16]
    return f"{safe_prefix[:100]}_{safe_corpus}_m{model_digest}_{int(dimensions)}"[:200]


class QdrantRAGIndex:
    def __init__(
        self,
        explicit_root: str | Path | None = None,
        client: QdrantRestClient | None = None,
        model: str | None = None,
    ) -> None:
        self.root = initialize_storage(explicit_root)
        self.corpus_id = load_or_create_corpus_identity(self.root)
        self.database_path = self.root / "normalized" / "approved_chunks.db"
        if not self.database_path.is_file():
            raise QdrantError("Embedding database is missing; run guarded ingestion and embedding first.")
        config = load_storage_config()
        embedding_config = config["embedding"]
        qdrant_config = config["qdrant"]
        self.model = model or os.environ.get(EMBEDDING_MODEL_ENV, "").strip() or str(
            embedding_config["model"]
        )
        endpoint = os.environ.get(QDRANT_ENDPOINT_ENV, "").strip() or str(
            qdrant_config["endpoint"]
        )
        self.client = client or QdrantRestClient(endpoint)
        self.guard_identity = build_guard_identity()
        self.batch_size = int(qdrant_config["upload_batch_size"])
        self.query_limit = int(qdrant_config["query_limit"])
        self.score_threshold = float(qdrant_config["score_threshold"])
        self.collection_prefix = str(qdrant_config["collection_prefix"])
        self._initialize_sync_table()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=30)
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize_sync_table(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS qdrant_sync (
                    chunk_id TEXT NOT NULL,
                    model TEXT NOT NULL,
                    collection_name TEXT NOT NULL,
                    text_sha256 TEXT NOT NULL,
                    synced_at TEXT NOT NULL,
                    PRIMARY KEY (chunk_id, model, collection_name)
                )
                """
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
            connection.commit()

    def _process_invalidations(self) -> int:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT chunk_id, collection_name FROM rag_invalidations "
                "ORDER BY created_at, chunk_id"
            ).fetchall()
        grouped: dict[str, list[str]] = {}
        chunk_ids: dict[str, list[str]] = {}
        for chunk_id, collection in rows:
            grouped.setdefault(str(collection), []).append(_point_id(str(chunk_id)))
            chunk_ids.setdefault(str(collection), []).append(str(chunk_id))
        deleted = 0
        for collection, point_ids in grouped.items():
            delete_points = getattr(self.client, "delete_points", None)
            if not callable(delete_points):
                raise QdrantError("Qdrant client cannot process durable invalidations.")
            delete_points(collection, point_ids)
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.executemany(
                    "DELETE FROM rag_invalidations "
                    "WHERE chunk_id = ? AND collection_name = ?",
                    [(chunk_id, collection) for chunk_id in chunk_ids[collection]],
                )
                connection.commit()
            deleted += len(point_ids)
        return deleted

    def approved_payload(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        chunk_id = str(payload.get("chunk_id", ""))
        payload_hash = str(payload.get("text_sha256", "")).lower()
        payload_corpus_id = str(payload.get("corpus_id", "")).lower()
        payload_model = str(payload.get("model", ""))
        if (
            not chunk_id
            or len(payload_hash) != 64
            or payload_corpus_id != self.corpus_id
            or payload_model != self.model
        ):
            return None
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT text, text_sha256, guard_version, policy_hash, intent_db_hash "
                "FROM chunks WHERE chunk_id = ? AND status = 'ALLOWED'",
                (chunk_id,),
            ).fetchone()
        if not row or not isinstance(row[0], str):
            return None
        text, stored_hash, guard_version, policy_hash, intent_db_hash = row
        actual_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if not (
            hmac.compare_digest(actual_hash, str(stored_hash))
            and hmac.compare_digest(payload_hash, str(stored_hash))
            and guard_version == self.guard_identity.guard_version
            and policy_hash == self.guard_identity.policy_hash
            and intent_db_hash == self.guard_identity.intent_db_hash
        ):
            return None
        approved = dict(payload)
        approved["text"] = text
        return approved

    def _dimensions(self) -> int:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT dimensions FROM embedding_models WHERE model = ?",
                (self.model,),
            ).fetchone()
        if not row:
            raise QdrantError(f"No embeddings found for model {self.model}.")
        return int(row[0])

    def ensure_collection(self) -> tuple[str, int]:
        dimensions = self._dimensions()
        collection = _collection_name(
            self.collection_prefix, self.corpus_id, self.model, dimensions
        )
        info = self.client.collection_info(collection)
        if info is None:
            self.client.create_collection(collection, dimensions)
            with closing(self._connect()) as connection:
                connection.execute(
                    "DELETE FROM qdrant_sync WHERE collection_name = ?", (collection,)
                )
                connection.commit()
        else:
            reported_dimensions = info.get("dimensions")
            if reported_dimensions is None:
                reported_dimensions = (
                    info.get("result", {})
                    .get("config", {})
                    .get("params", {})
                    .get("vectors", {})
                    .get("size")
                )
            if (
                reported_dimensions is not None
                and int(reported_dimensions) != dimensions
            ):
                raise QdrantError(
                    "Existing Qdrant collection dimensions do not match SQLite."
                )
        return collection, dimensions

    def _pending(self, collection: str, limit: int) -> list[dict[str, Any]]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT c.chunk_id, c.document_id, c.relative_path, c.chunk_index,
                       c.text, c.text_sha256, c.metadata_json,
                       e.dimensions, e.vector_blob
                FROM chunks AS c
                JOIN embeddings AS e
                  ON e.chunk_id = c.chunk_id AND e.model = ?
                 AND e.text_sha256 = c.text_sha256
                LEFT JOIN qdrant_sync AS s
                  ON s.chunk_id = c.chunk_id AND s.model = e.model
                 AND s.collection_name = ? AND s.text_sha256 = c.text_sha256
                WHERE c.status = 'ALLOWED' AND c.text IS NOT NULL
                  AND s.chunk_id IS NULL
                ORDER BY c.relative_path, c.chunk_index
                LIMIT ?
                """,
                (self.model, collection, int(limit)),
            ).fetchall()
        return [
            {
                "chunk_id": row[0], "document_id": row[1],
                "relative_path": row[2], "chunk_index": row[3],
                "text": row[4], "text_sha256": row[5],
                "metadata": json.loads(row[6]), "dimensions": row[7],
                "vector": _unpack_vector(row[8], row[7]),
            }
            for row in rows
        ]

    def _mark_synced(self, collection: str, items: list[dict[str, Any]]) -> None:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.executemany(
                "INSERT OR REPLACE INTO qdrant_sync "
                "(chunk_id, model, collection_name, text_sha256, synced_at) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (item["chunk_id"], self.model, collection, item["text_sha256"], timestamp)
                    for item in items
                ],
            )
            connection.commit()

    def _remaining_count(self, collection: str) -> int:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT COUNT(*)
                FROM chunks AS c
                JOIN embeddings AS e
                  ON e.chunk_id = c.chunk_id AND e.model = ?
                 AND e.text_sha256 = c.text_sha256
                LEFT JOIN qdrant_sync AS s
                  ON s.chunk_id = c.chunk_id AND s.model = e.model
                 AND s.collection_name = ? AND s.text_sha256 = c.text_sha256
                WHERE c.status = 'ALLOWED' AND c.text IS NOT NULL
                  AND s.chunk_id IS NULL
                """,
                (self.model, collection),
            ).fetchone()
        return int(row[0])

    def _assert_no_stale_embeddings(self) -> None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT c.chunk_id
                FROM chunks AS c
                JOIN embeddings AS e
                  ON e.chunk_id = c.chunk_id AND e.model = ?
                WHERE c.status = 'ALLOWED'
                  AND e.text_sha256 != c.text_sha256
                LIMIT 1
                """,
                (self.model,),
            ).fetchone()
        if row:
            raise QdrantError(
                "Stale embedding does not match the current approved chunk."
            )

    def sync(self, max_points: int = 0) -> QdrantSyncStats:
        deleted = self._process_invalidations()
        collection, _ = self.ensure_collection()
        self._assert_no_stale_embeddings()
        stats = QdrantSyncStats(collection=collection, deleted=deleted)
        budget = max(0, int(max_points))
        while True:
            limit = self.batch_size
            if budget:
                remaining_budget = budget - stats.uploaded
                if remaining_budget <= 0:
                    break
                limit = min(limit, remaining_budget)
            items = self._pending(collection, limit)
            if not items:
                break
            points = []
            for item in items:
                _verify_payload_integrity(item)
                metadata = item["metadata"]
                points.append(
                    {
                        "id": _point_id(item["chunk_id"]),
                        "vector": item["vector"],
                        "payload": {
                            "corpus_id": self.corpus_id,
                            "chunk_id": item["chunk_id"],
                            "document_id": item["document_id"],
                            "relative_path": item["relative_path"],
                            "chunk_index": item["chunk_index"],
                            "text_sha256": item["text_sha256"],
                            "extension": metadata.get("extension", ""),
                            "model": self.model,
                            "text": item["text"],
                        },
                    }
                )
            self.client.upsert(collection, points)
            self._mark_synced(collection, items)
            stats.batches += 1
            stats.uploaded += len(items)
        stats.remaining = self._remaining_count(collection)
        return stats


class QdrantRAGRetriever:
    def __init__(
        self,
        index: QdrantRAGIndex,
        embedding_client: OllamaEmbeddingClient,
    ) -> None:
        if embedding_client.model != index.model:
            raise ValueError("Query and index embedding models must match.")
        self.index = index
        self.embedding_client = embedding_client

    def retrieve(
        self,
        query_text: str,
        limit: int | None = None,
        filters: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        query = str(query_text or "").strip()
        if not query or len(query) > 8000:
            raise ValueError("RAG query must contain 1 to 8000 characters.")
        collection, dimensions = self.index.ensure_collection()
        vector = self.embedding_client.embed([query])[0]
        if len(vector) != dimensions:
            raise QdrantError("Query embedding dimensions do not match the collection.")
        effective_filters = dict(filters or {})
        for key, expected in {
            "corpus_id": self.index.corpus_id,
            "model": self.index.model,
        }.items():
            supplied = effective_filters.get(key)
            if supplied is not None and str(supplied) != expected:
                raise ValueError(f"RAG query cannot override reserved filter {key}.")
            effective_filters[key] = expected
        points = self.index.client.query(
            collection,
            vector,
            limit or self.index.query_limit,
            self.index.score_threshold,
            effective_filters,
        )
        results = []
        for point in points:
            payload = point.get("payload", {})
            if (
                not isinstance(payload, dict)
                or payload.get("model") != self.index.model
                or str(payload.get("corpus_id", "")).lower() != self.index.corpus_id
            ):
                continue
            payload = self.index.approved_payload(payload)
            if payload is None:
                continue
            results.append(
                {
                    "score": float(point.get("score", 0.0)),
                    "chunk_id": payload.get("chunk_id"),
                    "document_id": payload.get("document_id"),
                    "relative_path": payload.get("relative_path"),
                    "chunk_index": payload.get("chunk_index"),
                    "text": payload.get("text", ""),
                }
            )
        return results
