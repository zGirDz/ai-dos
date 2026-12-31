from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from knowledge_layer.rag.document_loader import DocumentUnit, iter_corpus_units
from knowledge_layer.rag.storage_layout import load_storage_config


WHITESPACE_RE = re.compile(r"[ \t\f\v]+")
BLANK_LINES_RE = re.compile(r"\n{3,}")


@dataclass(frozen=True)
class NormalizedChunk:
    chunk_id: str
    document_id: str
    relative_path: str
    chunk_index: int
    text: str
    text_sha256: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ChunkingStats:
    units_seen: int = 0
    chunks_emitted: int = 0
    duplicate_units: int = 0
    duplicate_chunks: int = 0
    empty_units: int = 0
    characters_emitted: int = 0


def normalize_text(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", str(value or ""))
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    normalized = "".join(
        character
        for character in normalized
        if character in {"\n", "\t"}
        or unicodedata.category(character) not in {"Cc", "Cf", "Cs"}
    )
    lines = [WHITESPACE_RE.sub(" ", line).strip() for line in normalized.split("\n")]
    return BLANK_LINES_RE.sub("\n\n", "\n".join(lines)).strip()


def split_text(
    text: str,
    max_chars: int = 2800,
    overlap_chars: int = 280,
    minimum_chars: int = 120,
) -> Iterator[str]:
    if max_chars < 256:
        raise ValueError("max_chars must be at least 256.")
    if overlap_chars < 0 or overlap_chars >= max_chars:
        raise ValueError("overlap_chars must be between 0 and max_chars - 1.")
    if minimum_chars < 1 or minimum_chars > max_chars:
        raise ValueError("minimum_chars must be between 1 and max_chars.")

    source = normalize_text(text)
    if not source:
        return

    position = 0
    while position < len(source):
        end = min(position + max_chars, len(source))
        if end < len(source):
            window = source[position:end]
            boundary = max(window.rfind("\n\n"), window.rfind(". "), window.rfind(" "))
            if boundary >= max_chars // 2:
                end = position + boundary + (1 if window[boundary] == " " else 0)
        current = source[position:end].strip()
        is_last = end >= len(source)
        if is_last and len(current) < minimum_chars and position > 0:
            # A tiny tail adds little retrieval value and is already represented
            # by the overlap in the previous chunk.
            break
        if current:
            yield current
        if is_last:
            break
        next_position = max(end - overlap_chars, position + 1)
        if next_position > 0 and next_position < len(source):
            following_space = source.find(" ", next_position, end)
            if following_space >= 0:
                next_position = following_space + 1
        position = next_position


class CorpusChunker:
    def __init__(
        self,
        max_chars: int = 2800,
        overlap_chars: int = 280,
        minimum_chars: int = 120,
    ) -> None:
        self.max_chars = max_chars
        self.overlap_chars = overlap_chars
        self.minimum_chars = minimum_chars
        self.stats = ChunkingStats()
        self._seen_units: set[bytes] = set()
        self._seen_chunks: set[bytes] = set()
        self._document_indexes: dict[str, int] = {}

    @classmethod
    def from_config(cls) -> "CorpusChunker":
        settings = load_storage_config()["chunking"]
        return cls(
            max_chars=int(settings["max_chars"]),
            overlap_chars=int(settings["overlap_chars"]),
            minimum_chars=int(settings["minimum_chars"]),
        )

    def process(self, units: Iterable[DocumentUnit]) -> Iterator[NormalizedChunk]:
        for unit in units:
            self.stats.units_seen += 1
            normalized_unit = normalize_text(unit.text)
            if not normalized_unit:
                self.stats.empty_units += 1
                continue
            unit_hash = hashlib.sha256(normalized_unit.encode("utf-8")).digest()
            if unit_hash in self._seen_units:
                self.stats.duplicate_units += 1
                continue
            self._seen_units.add(unit_hash)

            for text in split_text(
                normalized_unit,
                max_chars=self.max_chars,
                overlap_chars=self.overlap_chars,
                minimum_chars=self.minimum_chars,
            ):
                text_hash_bytes = hashlib.sha256(text.encode("utf-8")).digest()
                if text_hash_bytes in self._seen_chunks:
                    self.stats.duplicate_chunks += 1
                    continue
                self._seen_chunks.add(text_hash_bytes)
                text_hash = text_hash_bytes.hex()
                chunk_index = self._document_indexes.get(unit.document_id, 0)
                self._document_indexes[unit.document_id] = chunk_index + 1
                chunk_id = hashlib.sha256(
                    f"{unit.document_id}:{chunk_index}:{text_hash}".encode("utf-8")
                ).hexdigest()
                self.stats.chunks_emitted += 1
                self.stats.characters_emitted += len(text)
                yield NormalizedChunk(
                    chunk_id=chunk_id,
                    document_id=unit.document_id,
                    relative_path=unit.relative_path,
                    chunk_index=chunk_index,
                    text=text,
                    text_sha256=text_hash,
                    metadata={
                        **unit.metadata,
                        "source_unit_index": unit.unit_index,
                        "character_count": len(text),
                    },
                )


def iter_corpus_chunks(
    explicit_root: str | Path | None = None,
) -> tuple[Iterator[NormalizedChunk], CorpusChunker]:
    chunker = CorpusChunker.from_config()
    return chunker.process(iter_corpus_units(explicit_root)), chunker
