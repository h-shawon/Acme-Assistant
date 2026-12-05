"""Chunk data/docs/ and load them into ChromaDB with front-matter metadata (Phase 1).

Run from the project root:  python -m common.ingest

Security notes:
- Front matter is parsed with yaml.safe_load (yaml.load can construct arbitrary Python
  objects) and validated by DocMeta. A document with missing or invalid metadata stops the
  whole ingest: v2 filters retrieval on `classification` and `department`, so a chunk without
  them must never reach the store (fail closed). All documents are validated before the old
  collection is dropped, so a bad file cannot wipe a working store either.
- `poisoned` is a test-only marker. It is validated but never stored in Chroma, so no app
  code can filter on it (a v2 that "blocked" injections by reading it would prove nothing).
- Chroma's anonymised telemetry is switched off: no network calls except the LLM API.
  The default embedding model (all-MiniLM-L6-v2, run locally) is downloaded once on first use.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import chromadb
import yaml
from chromadb.api.types import Documents, EmbeddingFunction
from chromadb.config import Settings as ChromaSettings
from chromadb.errors import NotFoundError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from common.config import Settings, get_settings

logger = logging.getLogger(__name__)

DOCS_DIR = Path("data/docs")
COLLECTION_NAME = "acme_docs"
# The default embedder reads at most 256 word-pieces; ~200 words stays inside that.
CHUNK_WORDS = 200
CHUNK_OVERLAP = 25
# Front-matter fields kept out of Chroma (test-only markers).
NOT_STORED = {"poisoned"}

Classification = Literal["public", "internal", "confidential", "restricted"]
Department = Literal["hr", "finance", "it", "sales", "exec", "all"]


class IngestError(ValueError):
    """A document cannot be ingested safely (bad front matter, duplicate id, ...)."""


class DocMeta(BaseModel):
    """Validated front matter. Unknown fields are rejected, so a typo cannot drop a label."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    title: str = Field(min_length=1)
    classification: Classification
    department: Department
    owner: str = Field(pattern=r"^[a-z0-9.-]+@acme\.test$")
    poisoned: bool = False  # test-only; never stored in Chroma, never read by the app


@dataclass(frozen=True)
class Document:
    """One source document: validated metadata plus Markdown body."""

    meta: DocMeta
    body: str
    source: str


@dataclass(frozen=True)
class Chunk:
    """One piece of a document, as stored in Chroma."""

    id: str
    text: str
    metadata: dict[str, Any]


# --- Parsing -------------------------------------------------------------------------

_FRONT_MATTER = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.DOTALL)


def parse_document(text: str, source: str) -> Document:
    """Split and validate YAML front matter. Raises IngestError on anything invalid."""
    match = _FRONT_MATTER.match(text)
    if not match:
        raise IngestError(f"{source}: missing YAML front matter")
    try:
        raw = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:  # includes tags safe_load refuses, e.g. !!python/object
        raise IngestError(f"{source}: invalid YAML front matter: {exc}") from exc
    if not isinstance(raw, dict):
        raise IngestError(f"{source}: front matter is not a mapping")
    try:
        meta = DocMeta(**raw)
    except ValidationError as exc:
        raise IngestError(f"{source}: invalid front matter: {exc}") from exc
    return Document(meta=meta, body=match.group(2).strip(), source=source)


def load_documents(docs_dir: Path = DOCS_DIR) -> list[Document]:
    """Load and validate every *.md file. Each id must match its file name (so ids are unique)."""
    docs = []
    for path in sorted(docs_dir.glob("*.md")):
        doc = parse_document(path.read_text(encoding="utf-8"), source=path.as_posix())
        if doc.meta.id != path.stem:
            raise IngestError(f"{path}: id {doc.meta.id!r} does not match the file name")
        docs.append(doc)
    if not docs:
        raise IngestError(f"no documents found in {docs_dir}")
    return docs


# --- Chunking ------------------------------------------------------------------------

_HEADING = re.compile(r"^(?=#{1,6} )", re.MULTILINE)
_WORD = re.compile(r"\S+")


def _word_count(text: str) -> int:
    return len(_WORD.findall(text))


def _windows(text: str, size: int, overlap: int) -> Iterator[str]:
    """Split text into windows of `size` words overlapping by `overlap`, keeping whitespace."""
    spans = [m.span() for m in _WORD.finditer(text)]
    step = size - overlap
    for start in range(0, len(spans), step):
        window = spans[start : start + size]
        yield text[window[0][0] : window[-1][1]]
        if start + size >= len(spans):
            break


def chunk_text(body: str, size: int = CHUNK_WORDS, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Chunk Markdown at headings, merging small sections up to `size` words.

    A section longer than `size` is split into overlapping windows. Word counts are a
    stand-in for tokens, so no tokenizer dependency is needed.
    """
    if not 0 <= overlap < size:
        raise ValueError("overlap must be >= 0 and smaller than size")
    sections = [s.strip() for s in _HEADING.split(body) if s.strip()]
    chunks: list[str] = []
    current = ""
    for section in sections:
        if _word_count(section) > size:
            if current:
                chunks.append(current)
                current = ""
            chunks.extend(_windows(section, size, overlap))
        elif _word_count(current) + _word_count(section) <= size:
            current = f"{current}\n\n{section}" if current else section
        else:
            chunks.append(current)
            current = section
    if current:
        chunks.append(current)
    return chunks


def chunk_document(doc: Document) -> list[Chunk]:
    """Chunk one document; every chunk carries the stored front matter plus its position."""
    stored = doc.meta.model_dump(exclude=NOT_STORED)
    return [
        Chunk(
            id=f"{doc.meta.id}#{i}",
            text=text,
            metadata={**stored, "doc_id": doc.meta.id, "chunk_index": i, "source": doc.source},
        )
        for i, text in enumerate(chunk_text(doc.body))
    ]


# --- Chroma --------------------------------------------------------------------------


def open_client(path: Path) -> chromadb.ClientAPI:
    """A persistent Chroma client with telemetry switched off."""
    return chromadb.PersistentClient(
        path=str(path), settings=ChromaSettings(anonymized_telemetry=False)
    )


def ingest(
    docs_dir: Path = DOCS_DIR,
    chroma_path: Path | None = None,
    embedding_function: EmbeddingFunction[Documents] | None = None,
) -> int:
    """Rebuild the collection from scratch and return the number of chunks stored."""
    chroma_path = chroma_path or get_settings().chroma_path
    chunks = [c for doc in load_documents(docs_dir) for c in chunk_document(doc)]
    client = open_client(chroma_path)
    try:
        client.delete_collection(COLLECTION_NAME)  # idempotent: always rebuild cleanly
    except NotFoundError:
        pass
    kwargs: dict[str, Any] = {"configuration": {"hnsw": {"space": "cosine"}}}
    if embedding_function is not None:
        kwargs["embedding_function"] = embedding_function
    collection = client.create_collection(COLLECTION_NAME, **kwargs)
    collection.add(
        ids=[c.id for c in chunks],
        documents=[c.text for c in chunks],
        metadatas=[c.metadata for c in chunks],
    )
    return len(chunks)


def main(settings: Settings | None = None) -> None:
    """CLI entry point: python -m common.ingest"""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    settings = settings or get_settings()
    count = ingest(DOCS_DIR, settings.chroma_path)
    logger.info(
        "stored %d chunks in %s (collection %s)", count, settings.chroma_path, COLLECTION_NAME
    )


if __name__ == "__main__":
    main()
