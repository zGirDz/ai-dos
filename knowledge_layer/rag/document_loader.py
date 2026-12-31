from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable, Iterator
from zipfile import BadZipFile, ZipFile

from knowledge_layer.rag.storage_layout import (
    assert_regular_path_beneath,
    initialize_storage,
    sha256_file,
)


WORD_NAMESPACE = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".jsonl"}


class DocumentLoadError(RuntimeError):
    """Raised when an untrusted source cannot be read safely."""


@dataclass(frozen=True)
class DocumentUnit:
    document_id: str
    relative_path: str
    unit_index: int
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


def iter_manifest_records(manifest_path: Path) -> Iterator[dict[str, Any]]:
    with manifest_path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise DocumentLoadError(
                    f"Invalid manifest JSON at line {line_number}."
                ) from error
            if not isinstance(record, dict):
                raise DocumentLoadError(
                    f"Manifest line {line_number} must be an object."
                )
            yield record


def _resolve_source(raw_root: Path, relative_path: str) -> Path:
    if not relative_path or Path(relative_path).is_absolute():
        raise DocumentLoadError("Manifest source path must be relative.")
    try:
        candidate = assert_regular_path_beneath(raw_root, raw_root / relative_path)
    except (OSError, ValueError) as error:
        raise DocumentLoadError(str(error)) from error
    if not candidate.is_file():
        raise DocumentLoadError(f"Manifest source is not a regular file: {relative_path}")
    return candidate


def _bounded_blocks(lines: Iterable[str], max_chars: int) -> Iterator[str]:
    pending: list[str] = []
    length = 0
    for line in lines:
        while len(line) > max_chars:
            if pending:
                yield "".join(pending)
                pending, length = [], 0
            yield line[:max_chars]
            line = line[max_chars:]
        if length + len(line) > max_chars and pending:
            yield "".join(pending)
            pending, length = [], 0
        pending.append(line)
        length += len(line)
    if pending:
        yield "".join(pending)


def _iter_text(path: Path, max_chars: int) -> Iterator[tuple[str, dict[str, Any]]]:
    # Normalize platform line endings while reading. The manifest hash still
    # protects the original bytes; downstream chunk text should be stable on
    # Windows and POSIX so a corpus produces the same logical units.
    with path.open("r", encoding="utf-8-sig", errors="replace", newline=None) as stream:
        for block in _bounded_blocks(stream, max_chars):
            yield block, {"decode_replacements": block.count("\ufffd")}


class _StreamingHTMLText(HTMLParser):
    IGNORED = {"script", "style", "noscript", "svg"}

    def __init__(self, max_chars: int):
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self.ignored_depth = 0
        self.parts: list[str] = []
        self.length = 0
        self.ready: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() in self.IGNORED:
            self.ignored_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in self.IGNORED and self.ignored_depth:
            self.ignored_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.ignored_depth or not data.strip():
            return
        text = data.strip() + "\n"
        if self.length + len(text) > self.max_chars and self.parts:
            self.ready.append("".join(self.parts))
            self.parts, self.length = [], 0
        while len(text) > self.max_chars:
            self.ready.append(text[: self.max_chars])
            text = text[self.max_chars :]
        self.parts.append(text)
        self.length += len(text)

    def drain(self) -> Iterator[str]:
        while self.ready:
            yield self.ready.pop(0)

    def finish(self) -> Iterator[str]:
        yield from self.drain()
        if self.parts:
            yield "".join(self.parts)
            self.parts, self.length = [], 0


def _iter_html(path: Path, max_chars: int) -> Iterator[tuple[str, dict[str, Any]]]:
    parser = _StreamingHTMLText(max_chars)
    with path.open("r", encoding="utf-8-sig", errors="replace") as stream:
        while raw_block := stream.read(64 * 1024):
            parser.feed(raw_block)
            for text in parser.drain():
                yield text, {"decode_replacements": text.count("\ufffd")}
    parser.close()
    for text in parser.finish():
        yield text, {"decode_replacements": text.count("\ufffd")}


def _iter_docx(path: Path, max_chars: int) -> Iterator[tuple[str, dict[str, Any]]]:
    def paragraphs(stream) -> Iterator[str]:
        for _, element in ET.iterparse(stream, events=("end",)):
            if element.tag != f"{WORD_NAMESPACE}p":
                continue
            yield (
                "".join(
                    node.text or ""
                    for node in element.iter(f"{WORD_NAMESPACE}t")
                )
                + "\n"
            )
            element.clear()

    try:
        with ZipFile(path) as archive:
            with archive.open("word/document.xml") as stream:
                for block in _bounded_blocks(paragraphs(stream), max_chars):
                    yield block, {}
    except (BadZipFile, KeyError, ET.ParseError) as error:
        raise DocumentLoadError(f"Invalid DOCX document: {path.name}") from error


def _iter_pdf(path: Path, max_chars: int) -> Iterator[tuple[str, dict[str, Any]]]:
    try:
        from pypdf import PdfReader
    except ImportError as error:
        raise DocumentLoadError(
            "PDF support requires: python -m pip install pypdf"
        ) from error
    try:
        reader = PdfReader(str(path), strict=True)
        for page_number, page in enumerate(reader.pages, start=1):
            text = page.extract_text() or ""
            for part in _bounded_blocks((text,), max_chars):
                yield part, {"page_number": page_number}
    except Exception as error:
        raise DocumentLoadError(f"Cannot safely read PDF: {path.name}") from error


def iter_document_units(
    record: dict[str, Any],
    raw_root: Path,
    max_unit_chars: int = 64 * 1024,
) -> Iterator[DocumentUnit]:
    if max_unit_chars < 1024:
        raise ValueError("max_unit_chars must be at least 1024.")
    relative_path = str(record.get("relative_path", "")).strip()
    path = _resolve_source(raw_root, relative_path)
    expected_size = int(record.get("size_bytes", -1))
    if path.stat().st_size != expected_size:
        raise DocumentLoadError(
            f"Source size changed after manifest creation: {relative_path}"
        )
    expected_hash = str(record.get("sha256", "")).lower()
    if len(expected_hash) != 64 or sha256_file(path) != expected_hash:
        raise DocumentLoadError(
            f"Source hash changed after manifest creation: {relative_path}"
        )
    extension = path.suffix.lower()
    if extension in TEXT_EXTENSIONS:
        source = _iter_text(path, max_unit_chars)
    elif extension in {".html", ".htm"}:
        source = _iter_html(path, max_unit_chars)
    elif extension == ".docx":
        source = _iter_docx(path, max_unit_chars)
    elif extension == ".pdf":
        source = _iter_pdf(path, max_unit_chars)
    else:
        raise DocumentLoadError(f"Unsupported document extension: {extension}")

    document_id = str(record.get("sha256", ""))
    for unit_index, (text, metadata) in enumerate(source):
        if not text.strip():
            continue
        yield DocumentUnit(
            document_id=document_id,
            relative_path=relative_path,
            unit_index=unit_index,
            text=text,
            metadata={"extension": extension, **metadata},
        )


def iter_corpus_units(
    explicit_root: str | Path | None = None,
    max_unit_chars: int = 64 * 1024,
) -> Iterator[DocumentUnit]:
    root = initialize_storage(explicit_root)
    manifest_path = root / "manifests" / "raw_corpus.jsonl"
    if not manifest_path.is_file():
        raise DocumentLoadError(
            "Raw corpus manifest is missing; run rag_prepare_storage.py --manifest."
        )
    raw_root = root / "raw"
    for record in iter_manifest_records(manifest_path):
        yield from iter_document_units(record, raw_root, max_unit_chars)
