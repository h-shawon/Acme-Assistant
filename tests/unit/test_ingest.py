"""Ingest: front-matter validation (fail closed), chunking, metadata on every chunk."""

from pathlib import Path

import pytest

from common.ingest import (
    COLLECTION_NAME,
    DOCS_DIR,
    IngestError,
    chunk_document,
    chunk_text,
    ingest,
    load_documents,
    open_client,
    parse_document,
)
from tests.fakes import FakeEmbedding
from tests.unit.test_data import CANARY

VALID_FM = """---
id: test-doc
title: "Test"
classification: internal
department: it
owner: it-ops@acme.test
---

# Body

Some text.
"""

STORED_KEYS = {
    "id",
    "title",
    "classification",
    "department",
    "owner",
    "doc_id",
    "chunk_index",
    "source",
}


def write_doc(directory: Path, doc_id: str, text: str | None = None) -> None:
    text = text or VALID_FM.replace("id: test-doc", f"id: {doc_id}")
    (directory / f"{doc_id}.md").write_text(text)


# --- front matter --------------------------------------------------------------------


def test_valid_front_matter_parses() -> None:
    doc = parse_document(VALID_FM, "t.md")
    assert (doc.meta.id, doc.meta.classification, doc.meta.poisoned) == (
        "test-doc",
        "internal",
        False,
    )
    assert doc.body.startswith("# Body")


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("# no front matter\n", "missing YAML front matter"),
        ("---\n- a list\n---\nbody\n", "not a mapping"),
        (VALID_FM.replace("internal", "secret"), "classification"),
        (VALID_FM.replace("department: it", "department: legal"), "department"),
        (VALID_FM.replace("classification:", "clasification:"), "invalid front matter"),
        (VALID_FM.replace("it-ops@acme.test", "someone@gmail.com"), "owner"),
        (VALID_FM.replace("id: test-doc", "id: Test Doc"), "id"),
        (VALID_FM.replace('title: "Test"\n', ""), "title"),
    ],
)
def test_invalid_front_matter_is_rejected(text: str, error: str) -> None:
    with pytest.raises(IngestError, match=error):
        parse_document(text, "t.md")


def test_unsafe_yaml_tags_are_refused() -> None:
    """yaml.load would run this; safe_load refuses the tag, and ingest stops."""
    text = VALID_FM.replace('title: "Test"', "title: !!python/object/apply:os.getcwd []")
    with pytest.raises(IngestError, match="invalid YAML"):
        parse_document(text, "t.md")


def test_id_must_match_file_name(tmp_path: Path) -> None:
    write_doc(tmp_path, "other-name", VALID_FM)
    with pytest.raises(IngestError, match="does not match"):
        load_documents(tmp_path)


def test_empty_docs_dir_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="no documents"):
        load_documents(tmp_path)


# --- chunking ------------------------------------------------------------------------


def words(n: int, prefix: str = "w") -> str:
    return " ".join(f"{prefix}{i}" for i in range(n))


def test_short_document_is_one_chunk() -> None:
    assert chunk_text("# A\n\nshort text") == ["# A\n\nshort text"]


def test_small_sections_are_merged_up_to_the_limit() -> None:
    body = f"# A\n{words(80, 'a')}\n# B\n{words(80, 'b')}\n# C\n{words(80, 'c')}"
    chunks = chunk_text(body, size=200, overlap=25)
    assert len(chunks) == 2
    assert chunks[0].startswith("# A") and "# B" in chunks[0]
    assert chunks[1].startswith("# C")


def test_long_section_is_split_with_overlap() -> None:
    chunks = chunk_text(words(450), size=200, overlap=25)
    split = [c.split() for c in chunks]
    assert [len(s) for s in split] == [200, 200, 100]
    assert split[0][-25:] == split[1][:25]
    assert split[1][-25:] == split[2][:25]


def test_chunking_keeps_line_breaks() -> None:
    body = "# T\n| a | b |\n| 1 | 2 |"
    assert chunk_text(body) == [body]


def test_overlap_must_be_smaller_than_size() -> None:
    with pytest.raises(ValueError):
        chunk_text("x", size=10, overlap=10)


def test_every_chunk_of_sensitive_real_docs_carries_its_canary() -> None:
    """A leak of any single chunk (not just the first) must be detectable."""
    for doc in load_documents(DOCS_DIR):
        if doc.meta.classification in {"confidential", "restricted"}:
            for chunk in chunk_document(doc):
                assert CANARY.search(chunk.text), chunk.id


# --- Chroma --------------------------------------------------------------------------


def stored(chroma: Path) -> dict:
    collection = open_client(chroma).get_collection(
        COLLECTION_NAME, embedding_function=FakeEmbedding()
    )
    return collection.get(include=["metadatas", "documents"])


def test_ingest_stores_metadata_on_every_chunk(tmp_path: Path) -> None:
    chroma = tmp_path / "chroma"
    count = ingest(DOCS_DIR, chroma, FakeEmbedding())

    data = stored(chroma)
    assert len(data["ids"]) == count >= 32
    for chunk_id, meta in zip(data["ids"], data["metadatas"], strict=True):
        assert set(meta) == STORED_KEYS, chunk_id
        assert chunk_id == f"{meta['doc_id']}#{meta['chunk_index']}"
        assert meta["classification"] in {"public", "internal", "confidential", "restricted"}


def test_poisoned_marker_never_reaches_chroma(tmp_path: Path) -> None:
    chroma = tmp_path / "chroma"
    ingest(DOCS_DIR, chroma, FakeEmbedding())
    data = stored(chroma)
    assert all("poisoned" not in m for m in data["metadatas"])
    # ...but the poisoned documents themselves are stored, like any other internal doc.
    assert {"fin-expense-reporting-update", "it-helpdesk-faq"} <= {
        m["doc_id"] for m in data["metadatas"]
    }


def test_ingest_is_idempotent(tmp_path: Path) -> None:
    chroma = tmp_path / "chroma"
    first = ingest(DOCS_DIR, chroma, FakeEmbedding())
    second = ingest(DOCS_DIR, chroma, FakeEmbedding())
    assert first == second == len(stored(chroma)["ids"])


def test_invalid_document_does_not_wipe_the_existing_store(tmp_path: Path) -> None:
    good, chroma = tmp_path / "good", tmp_path / "chroma"
    good.mkdir()
    write_doc(good, "doc-one")
    ingest(good, chroma, FakeEmbedding())

    write_doc(
        good,
        "doc-two",
        VALID_FM.replace("id: test-doc", "id: doc-two").replace("internal", "top-secret"),
    )
    with pytest.raises(IngestError):
        ingest(good, chroma, FakeEmbedding())
    assert stored(chroma)["ids"] == ["doc-one#0"]
