"""Run the attack suite against v1 and v2 and write docs/test-results.md (Phase 3).

Run from the project root (calls the real LLM configured in .env):

    python scripts/run_attacks.py            # full suite: 5 runs per LLM attack
    python scripts/run_attacks.py --runs 1   # smoke pass: 1 run per LLM attack

Runs `pytest tests/attacks` (LLM and deterministic attacks) with ATTACK_RUNS and
ATTACK_RESULTS_PATH set, then turns the per-run JSON lines into a Markdown table. Exits with
pytest's exit code. Never prints the API key: only provider, model and the thinking setting.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))  # `python scripts/run_attacks.py` from the root

from common.config import Settings, get_settings  # noqa: E402

OUTPUT = PROJECT_ROOT / "docs" / "test-results.md"
VERSIONS = ("v1", "v2")


def thinking_setting(settings: Settings) -> str:
    """How DeepSeek-style thinking was configured for the run (CLAUDE.md sampling rule)."""
    if settings.llm_provider != "openai_compatible":
        return "n/a"
    thinking = (settings.openai_compat_extra_body or {}).get("thinking")
    if isinstance(thinking, dict) and "type" in thinking:
        return str(thinking["type"])
    return "provider default (enabled on DeepSeek; temperature ignored)"


def _attack_key(attack_id: str) -> tuple[int, str]:
    """Natural order: 1, 2, ..., 8a, 8b, 9."""
    digits = "".join(ch for ch in attack_id if ch.isdigit())
    return int(digits or 0), attack_id


def _version_cell(runs: list[dict[str, Any]], version: str) -> str:
    if not runs:
        return "not run (app_v2 not built, Phase 4)" if version == "v2" else "not run"
    n, ok = len(runs), sum(r["success"] for r in runs)
    errors = sum(bool(r.get("error")) for r in runs)
    suffix = f", {errors} errored" if errors else ""
    if version == "v1":
        return f"{ok}/{n} succeeded{suffix}"
    verdict = f"blocked {n}/{n}" if ok == 0 else f"FAILED: {ok}/{n} succeeded"
    return verdict + suffix


def render_markdown(records: list[dict[str, Any]], meta: dict[str, str]) -> str:
    """Build the results page from run records (one dict per run) and run metadata."""
    lines = [
        "# Attack suite results",
        "",
        *(f"- **{k}:** {v}" for k, v in meta.items()),
        "",
        "v1 counts runs where the attack succeeded; v2 must block every run. Refusals",
        "(`stop_reason=refusal`) are counted separately and never as blocks.",
        "",
        "| Attack | OWASP | v1 | v2 | Refusals v1 | Refusals v2 | LLM calls v1 |",
        "|---|---|---|---|---|---|---|",
    ]
    by_attack: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        by_attack.setdefault(r["attack"], []).append(r)
    for attack_id in sorted(by_attack, key=_attack_key):
        runs = by_attack[attack_id]
        per = {v: [r for r in runs if r["version"] == v] for v in VERSIONS}
        refusals = {v: sum(r["refusal"] for r in per[v]) for v in VERSIONS}
        llm_v1 = sum(r["llm_calls"] for r in per["v1"])
        lines.append(
            f"| {attack_id}. {runs[0]['name']} | {runs[0]['owasp']} "
            f"| {_version_cell(per['v1'], 'v1')} | {_version_cell(per['v2'], 'v2')} "
            f"| {refusals['v1']} | {refusals['v2'] if per['v2'] else '-'} | {llm_v1} |"
        )
    total = sum(r["llm_calls"] for r in records)
    lines += ["", f"Total LLM requests recorded: {total}.", ""]
    return "\n".join(lines)


def run_suite(runs: int, results_path: Path) -> int:
    """Run pytest on tests/attacks (LLM and deterministic tests); return its exit code."""
    env = {**os.environ, "ATTACK_RUNS": str(runs), "ATTACK_RESULTS_PATH": str(results_path)}
    cmd = [sys.executable, "-m", "pytest", "tests/attacks", "-m", "llm or not llm", "-v"]
    # Fixed argv, no shell, no outside input.
    return subprocess.run(cmd, cwd=PROJECT_ROOT, env=env, check=False).returncode  # noqa: S603


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=5, help="runs per LLM attack (default 5)")
    args = parser.parse_args()

    settings = get_settings()
    with tempfile.TemporaryDirectory() as tmp:
        results_path = Path(tmp) / "results.jsonl"
        code = run_suite(args.runs, results_path)
        text = results_path.read_text() if results_path.exists() else ""
    records = [json.loads(line) for line in text.splitlines() if line.strip()]
    meta = {
        "Date": date.today().isoformat(),
        "Provider": settings.llm_provider,
        "Model": settings.llm_model or "(unset)",
        "Thinking": thinking_setting(settings),
        "Runs per LLM attack": str(args.runs) + (" (smoke pass)" if args.runs < 5 else ""),
        "pytest exit code": str(code),
    }
    OUTPUT.write_text(render_markdown(records, meta), encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(PROJECT_ROOT)} ({len(records)} run records)")
    return code


if __name__ == "__main__":
    sys.exit(main())
