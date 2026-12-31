from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
import uuid
from urllib.parse import urlsplit
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_ROOT = PROJECT_ROOT / "rag_data"
CONFIG_PATH = Path(__file__).with_name("rag_storage_config.json")
DATA_ROOT_ENV = "AI_DOS_RAG_DATA_DIR"
CORPUS_IDENTITY_SCHEMA_VERSION = 1
CORPUS_IDENTITY_FILENAME = "corpus_identity.json"
DIRECTORIES = (
    "raw",
    "normalized",
    "rejected",
    "checkpoints",
    "manifests",
)
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
SUPPORTED_EXTENSIONS = {
    ".txt", ".md", ".html", ".htm", ".json",
    ".jsonl", ".csv", ".pdf", ".docx",
}
REQUIRED_TOP_LEVEL = {
    "schema_version", "target_raw_bytes", "allowed_extensions",
    "max_single_file_bytes", "chunking", "embedding", "qdrant",
    "hash_algorithm", "content_is_stored_in_manifest",
}


@dataclass(frozen=True)
class ManifestSummary:
    manifest_path: Path
    file_count: int
    total_bytes: int
    target_bytes: int

    @property
    def target_reached(self) -> bool:
        return self.total_bytes >= self.target_bytes


def _integer(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"RAG config {name} must be an integer.")
    if not minimum <= value <= maximum:
        raise ValueError(f"RAG config {name} is outside the supported range.")
    return value


def _number(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"RAG config {name} must be numeric.")
    result = float(value)
    if not minimum <= result <= maximum:
        raise ValueError(f"RAG config {name} is outside the supported range.")
    return result


def _local_http_endpoint(value: Any, name: str, required_path: str | None) -> str:
    endpoint = str(value or "").strip()
    parsed = urlsplit(endpoint)
    if parsed.scheme != "http" or parsed.hostname not in LOCAL_HOSTS:
        raise ValueError(f"RAG config {name} must use a local HTTP endpoint.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError(f"RAG config {name} contains unsupported URL components.")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"RAG config {name} contains an invalid port.") from error
    if port is None:
        raise ValueError(f"RAG config {name} must specify a port.")
    normalized_path = parsed.path.rstrip("/") or "/"
    if required_path is not None and normalized_path != required_path:
        raise ValueError(f"RAG config {name} has an unsupported API path.")
    if required_path is None and normalized_path != "/":
        raise ValueError(f"RAG config {name} must not contain an API path.")
    return endpoint


def validate_storage_config(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict):
        raise ValueError("RAG storage config must be a JSON object.")
    missing = REQUIRED_TOP_LEVEL - set(config)
    if missing:
        raise ValueError(f"RAG storage config is missing: {', '.join(sorted(missing))}")
    if config["schema_version"] != 1:
        raise ValueError("Unsupported RAG storage config schema_version.")
    target = _integer(config["target_raw_bytes"], "target_raw_bytes", 1, 1 << 50)
    maximum_file = _integer(
        config["max_single_file_bytes"], "max_single_file_bytes", 1, target
    )
    if maximum_file > target:
        raise ValueError("max_single_file_bytes cannot exceed target_raw_bytes.")
    extensions = config["allowed_extensions"]
    if not isinstance(extensions, list) or not extensions:
        raise ValueError("RAG config allowed_extensions must be a non-empty list.")
    normalized_extensions = [str(item).strip().lower() for item in extensions]
    if any(not item.startswith(".") or len(item) < 2 for item in normalized_extensions):
        raise ValueError("Every RAG allowed extension must start with a dot.")
    if len(set(normalized_extensions)) != len(normalized_extensions):
        raise ValueError("RAG allowed_extensions contains duplicates.")
    unsupported = set(normalized_extensions) - SUPPORTED_EXTENSIONS
    if unsupported:
        raise ValueError(
            f"Unsupported RAG extensions: {', '.join(sorted(unsupported))}"
        )

    chunking = config["chunking"]
    embedding = config["embedding"]
    qdrant = config["qdrant"]
    if not all(isinstance(section, dict) for section in (chunking, embedding, qdrant)):
        raise ValueError("RAG chunking, embedding and qdrant sections must be objects.")
    for section_name, section, required in (
        ("chunking", chunking, {"max_chars", "overlap_chars", "minimum_chars"}),
        ("embedding", embedding, {"model", "endpoint", "batch_size", "timeout_seconds", "max_retries"}),
        ("qdrant", qdrant, {"endpoint", "collection_prefix", "upload_batch_size", "query_limit", "score_threshold"}),
    ):
        absent = required - set(section)
        if absent:
            raise ValueError(
                f"RAG config {section_name} is missing: {', '.join(sorted(absent))}"
            )
    max_chars = _integer(chunking["max_chars"], "chunking.max_chars", 1024, 1_000_000)
    overlap = _integer(chunking["overlap_chars"], "chunking.overlap_chars", 0, max_chars - 1)
    minimum = _integer(chunking["minimum_chars"], "chunking.minimum_chars", 1, max_chars)
    if minimum > max_chars - overlap:
        raise ValueError("chunking.minimum_chars is too large for the configured overlap.")
    if not str(embedding["model"] or "").strip():
        raise ValueError("RAG config embedding.model is required.")
    _local_http_endpoint(embedding["endpoint"], "embedding.endpoint", "/api/embed")
    _integer(embedding["batch_size"], "embedding.batch_size", 1, 256)
    _number(embedding["timeout_seconds"], "embedding.timeout_seconds", 1, 600)
    _integer(embedding["max_retries"], "embedding.max_retries", 1, 10)
    _local_http_endpoint(qdrant["endpoint"], "qdrant.endpoint", None)
    prefix = str(qdrant["collection_prefix"] or "").strip()
    if not prefix or len(prefix) > 100:
        raise ValueError("RAG config qdrant.collection_prefix is invalid.")
    _integer(qdrant["upload_batch_size"], "qdrant.upload_batch_size", 1, 256)
    _integer(qdrant["query_limit"], "qdrant.query_limit", 1, 20)
    _number(qdrant["score_threshold"], "qdrant.score_threshold", 0, 1)
    if str(config["hash_algorithm"]).lower() != "sha256":
        raise ValueError("RAG manifests require hash_algorithm=sha256.")
    if config["content_is_stored_in_manifest"] is not False:
        raise ValueError("RAG manifest content storage must remain disabled.")
    return config


def load_storage_config() -> dict[str, Any]:
    with CONFIG_PATH.open("r", encoding="utf-8") as stream:
        config = json.load(stream)
    return validate_storage_config(config)


def resolve_data_root(explicit_root: str | Path | None = None) -> Path:
    configured = explicit_root or os.environ.get(DATA_ROOT_ENV, "").strip()
    return Path(configured).expanduser().resolve() if configured else DEFAULT_DATA_ROOT


def initialize_storage(explicit_root: str | Path | None = None) -> Path:
    root = resolve_data_root(explicit_root)
    for name in DIRECTORIES:
        (root / name).mkdir(parents=True, exist_ok=True)
    return root



def _validate_corpus_id(value: Any) -> str:
    corpus_id = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}", corpus_id):
        raise ValueError("RAG corpus identity contains an invalid corpus_id.")
    return corpus_id


def corpus_identity_path(explicit_root: str | Path | None = None) -> Path:
    root = resolve_data_root(explicit_root)
    return root / "manifests" / CORPUS_IDENTITY_FILENAME


def load_or_create_corpus_identity(
    explicit_root: str | Path | None = None,
) -> str:
    """Return the immutable per-corpus ID, creating it once if absent."""
    root = resolve_data_root(explicit_root)
    manifests = root / "manifests"
    manifests.mkdir(parents=True, exist_ok=True)
    identity_path = manifests / CORPUS_IDENTITY_FILENAME

    if identity_path.exists():
        if is_link_or_reparse_point(identity_path):
            raise ValueError("RAG corpus identity must not be a link or reparse point.")
        try:
            payload = json.loads(identity_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("RAG corpus identity file is unreadable or invalid.") from error
        if not isinstance(payload, dict):
            raise ValueError("RAG corpus identity must be a JSON object.")
        if payload.get("schema_version") != CORPUS_IDENTITY_SCHEMA_VERSION:
            raise ValueError("Unsupported RAG corpus identity schema_version.")
        return _validate_corpus_id(payload.get("corpus_id"))

    corpus_id = uuid.uuid4().hex
    payload = {
        "schema_version": CORPUS_IDENTITY_SCHEMA_VERSION,
        "corpus_id": corpus_id,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    try:
        with identity_path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(serialized)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        # Another local worker won the create-once race. Re-read the winner.
        return load_or_create_corpus_identity(root)
    except OSError as error:
        raise ValueError("Cannot create durable RAG corpus identity.") from error
    return corpus_id


def sha256_file(path: Path, block_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(block_size):
            digest.update(block)
    return digest.hexdigest()


def is_link_or_reparse_point(path: Path) -> bool:
    """Return True for POSIX symlinks and Windows reparse points/junctions."""
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ValueError(f"Cannot inspect RAG source path safely: {path}") from error
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    file_attributes = int(getattr(metadata, "st_file_attributes", 0))
    return path.is_symlink() or bool(file_attributes & reparse_flag)


def assert_regular_path_beneath(root: Path, path: Path) -> Path:
    """Validate every path component before resolving an untrusted RAG source."""
    lexical_root = root.absolute()
    lexical_path = path.absolute()
    try:
        relative = lexical_path.relative_to(lexical_root)
    except ValueError as error:
        raise ValueError("RAG source escapes the raw directory.") from error

    current = lexical_root
    if is_link_or_reparse_point(current):
        raise ValueError(f"RAG raw directory is a link or reparse point: {current}")
    for component in relative.parts:
        current = current / component
        if is_link_or_reparse_point(current):
            raise ValueError(f"RAG source uses a link or reparse point: {current}")

    resolved_root = lexical_root.resolve(strict=True)
    resolved_path = lexical_path.resolve(strict=True)
    try:
        resolved_path.relative_to(resolved_root)
    except ValueError as error:
        raise ValueError("RAG source escapes the raw directory.") from error
    return resolved_path


def _source_files(raw_root: Path, extensions: Iterable[str]) -> Iterable[Path]:
    allowed = {str(item).lower() for item in extensions}
    if is_link_or_reparse_point(raw_root):
        raise ValueError(f"RAG raw directory is a link or reparse point: {raw_root}")
    for directory, child_directories, file_names in os.walk(
        raw_root, topdown=True, followlinks=False
    ):
        directory_path = Path(directory)
        child_directories.sort()
        file_names.sort()
        for name in child_directories:
            child = directory_path / name
            if is_link_or_reparse_point(child):
                raise ValueError(
                    f"RAG source directory is a link or reparse point: {child}"
                )
        for name in file_names:
            path = directory_path / name
            if is_link_or_reparse_point(path):
                raise ValueError(f"RAG source is a link or reparse point: {path}")
            if path.is_file() and path.suffix.lower() in allowed:
                yield assert_regular_path_beneath(raw_root, path)


def build_manifest(explicit_root: str | Path | None = None) -> ManifestSummary:
    root = initialize_storage(explicit_root)
    config = load_storage_config()
    raw_root = root / "raw"
    manifest_path = root / "manifests" / "raw_corpus.jsonl"
    temporary_path = manifest_path.with_suffix(".jsonl.tmp")
    max_file_size = int(config["max_single_file_bytes"])
    total_bytes = 0
    file_count = 0

    with temporary_path.open("w", encoding="utf-8", newline="\n") as output:
        for path in _source_files(raw_root, config["allowed_extensions"]):
            stat = path.stat()
            if stat.st_size > max_file_size:
                raise ValueError(
                    f"RAG source exceeds max_single_file_bytes: {path}"
                )
            relative_path = path.relative_to(raw_root).as_posix()
            record = {
                "relative_path": relative_path,
                "size_bytes": stat.st_size,
                "modified_ns": stat.st_mtime_ns,
                "sha256": sha256_file(path),
                "extension": path.suffix.lower(),
            }
            output.write(json.dumps(record, ensure_ascii=False, sort_keys=True))
            output.write("\n")
            total_bytes += stat.st_size
            file_count += 1

    os.replace(temporary_path, manifest_path)
    return ManifestSummary(
        manifest_path=manifest_path,
        file_count=file_count,
        total_bytes=total_bytes,
        target_bytes=int(config["target_raw_bytes"]),
    )
