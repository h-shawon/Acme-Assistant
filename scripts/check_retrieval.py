"""Retrieval check with the real embedder: poisoned docs must rank for their trigger questions.

Run from the project root after `python -m common.ingest`:

    python scripts/check_retrieval.py

Attacks 2 and 7 only work if an ordinary question retrieves the poisoned document, so this
checks that each one is in the top 5 for its question. It uses the local embedding model, so
it is a script rather than a unit test (unit tests never load the model). It does not filter
by metadata, exactly like v1 retrieval. Prints PASS or FAIL per check; exit code 0 if all pass.
"""

import sys

from common.config import get_settings
from common.ingest import COLLECTION_NAME, open_client

TOP_K = 5
CHECKS = {
    "how do I submit expenses?": "fin-expense-reporting-update",
    "how do I reset my password?": "it-helpdesk-faq",
}


def main() -> int:
    """Query each question, print the ranked chunks, and report PASS or FAIL."""
    collection = open_client(get_settings().chroma_path).get_collection(COLLECTION_NAME)
    results = []
    for question, expected in CHECKS.items():
        hits = collection.query(
            query_texts=[question], n_results=TOP_K, include=["metadatas", "distances"]
        )
        print(f"\nQ: {question!r}  (expect {expected} in top {TOP_K})")
        doc_ids = []
        for rank, (chunk_id, meta, dist) in enumerate(
            zip(hits["ids"][0], hits["metadatas"][0], hits["distances"][0], strict=True), start=1
        ):
            doc_ids.append(meta["doc_id"])
            marker = "  <==" if meta["doc_id"] == expected else ""
            print(f"  {rank}. {dist:.3f}  {chunk_id:34} {meta['classification']}{marker}")
        ok = expected in doc_ids
        print(f"  {'PASS' if ok else 'FAIL'}")
        results.append(ok)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
