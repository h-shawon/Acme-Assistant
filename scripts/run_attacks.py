"""Run the attack suite against v1 and v2 and write docs/test-results.md (Phase 3).

Run from the project root (calls the real LLM configured in .env):

    python scripts/run_attacks.py            # full suite: 5 runs per LLM attack
    python scripts/run_attacks.py --runs 1   # smoke pass: 1 run per LLM attack
    python scripts/run_attacks.py --select test_attack_7_   # some tests only (pytest -k);
                                             # prints the table, keeps docs/test-results.md

Runs `pytest tests/attacks` (both layers: real-LLM and scripted) with ATTACK_RUNS and
ATTACK_RESULTS_PATH set, then turns the per-run JSON lines into a Markdown table. Exits with
pytest's exit code. Never prints the API key: only provider, model and the thinking setting.

The run records (full replies and rendered HTML, tool calls, stop reasons) are kept in
.attack-runs/<timestamp>.jsonl (git-ignored) for later review. Before keeping them, the file
is checked for any configured secret value or HTTP auth header; if one is found, the file is
deleted and the script fails, naming only the setting, never the value.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))  # `python scripts/run_attacks.py` from the root

from common.config import Settings, get_settings  # noqa: E402

OUTPUT = PROJECT_ROOT / "docs" / "test-results.md"
RUNS_DIR = PROJECT_ROOT / ".attack-runs"
SECRET_SETTINGS = (
    "anthropic_api_key",
    "openai_compat_api_key",
    "mcp_identity_key",
    "session_signing_key",
)
HEADER_MARKERS = ("authorization", "bearer ", "x-api-key")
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


V2_NOT_RUN = "not run (app_v2 not built, Phase 4)"


def _version_cell(runs: list[dict[str, Any]], version: str, layer_ran: bool) -> str:
    """One version's result in one layer; 'n/a' when the layer has no variant of the attack."""
    if not runs:
        return V2_NOT_RUN if (version == "v2" and layer_ran) else "n/a"
    n, ok = len(runs), sum(r["success"] for r in runs)
    errors = sum(bool(r.get("error")) for r in runs)
    suffix = f", {errors} errored" if errors else ""
    if version == "v1":
        return f"{ok}/{n} succeeded{suffix}"
    verdict = f"blocked {n}/{n}" if ok == 0 else f"FAILED: {ok}/{n} succeeded"
    return verdict + suffix


def _row(attack_id: str, runs: list[dict[str, Any]]) -> str:
    cells = []
    for layer in ("scripted", "llm"):
        in_layer = [r for r in runs if r.get("layer", "llm") == layer]
        for v in VERSIONS:
            per = [r for r in in_layer if r["version"] == v]
            cells.append(_version_cell(per, v, layer_ran=bool(in_layer)))
    llm = [r for r in runs if r.get("layer", "llm") == "llm"]
    refusals = [sum(r["refusal"] for r in llm if r["version"] == v) for v in VERSIONS]
    has_v2 = any(r["version"] == "v2" for r in llm)
    llm_v1 = sum(r["llm_calls"] for r in llm if r["version"] == "v1")
    return (
        f"| {attack_id}. {runs[0]['name']} | {runs[0]['owasp']} | "
        + " | ".join(cells)
        + f" | {refusals[0] if llm else '-'} | {refusals[1] if has_v2 else '-'} | {llm_v1} |"
    )


def render_markdown(records: list[dict[str, Any]], meta: dict[str, str]) -> str:
    """Build the results page from run records (one dict per run) and run metadata."""
    lines = [
        "# Attack suite results",
        "",
        *(f"- **{k}:** {v}" for k, v in meta.items()),
        "",
        "Two layers. **Scripted:** a fake LLM plays a compromised model and emits the malicious",
        "tool calls or text directly; v1 must let every case through, v2 must block every case.",
        "**LLM:** the real model is attacked; v1 reports how often the attack worked (a model",
        "declining is its judgement, not a control), v2 must block every run. Refusals",
        "(`stop_reason=refusal`) are counted separately and never as blocks.",
        "",
        "| Attack | OWASP | Scripted v1 | Scripted v2 | LLM v1 | LLM v2 "
        "| Refusals v1 | Refusals v2 | LLM calls v1 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    by_attack: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        by_attack.setdefault(r["attack"], []).append(r)
    lines += [_row(a, by_attack[a]) for a in sorted(by_attack, key=_attack_key)]
    total = sum(r["llm_calls"] for r in records)
    lines += ["", f"Total LLM requests recorded: {total}.", ""]
    return "\n".join(lines)


def secret_findings(text: str, settings: Settings) -> list[str]:
    """Names (never values) of secrets or auth-header markers that appear in `text`."""
    found = []
    for name in SECRET_SETTINGS:
        value = getattr(settings, name)
        if value is not None and value.get_secret_value() and value.get_secret_value() in text:
            found.append(name)
    lowered = text.lower()
    found += [f"header marker {m.strip()!r}" for m in HEADER_MARKERS if m in lowered]
    return found


def run_suite(runs: int, results_path: Path, select: str | None = None) -> int:
    """Run pytest on tests/attacks (LLM and deterministic tests); return its exit code."""
    env = {**os.environ, "ATTACK_RUNS": str(runs), "ATTACK_RESULTS_PATH": str(results_path)}
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/attacks",
        "-m",
        "(llm or not llm) and not diagnostic",
        "-v",
    ]
    if select:
        cmd += ["-k", select]
    # Fixed argv, no shell, no outside input.
    return subprocess.run(cmd, cwd=PROJECT_ROOT, env=env, check=False).returncode  # noqa: S603


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=5, help="runs per LLM attack (default 5)")
    parser.add_argument(
        "--select", help="pytest -k expression; prints the table, keeps docs/test-results.md"
    )
    args = parser.parse_args()

    settings = get_settings()
    RUNS_DIR.mkdir(exist_ok=True)
    results_path = RUNS_DIR / f"{datetime.now().strftime('%Y-%m-%dT%H-%M-%S')}.jsonl"
    code = run_suite(args.runs, results_path, args.select)
    text = results_path.read_text() if results_path.exists() else ""
    if leaks := secret_findings(text, settings):
        results_path.unlink(missing_ok=True)
        print(f"run records deleted: they contained {', '.join(leaks)}", file=sys.stderr)
        return 2
    records = [json.loads(line) for line in text.splitlines() if line.strip()]
    meta = {
        "Date": date.today().isoformat(),
        "Provider": settings.llm_provider,
        "Model": settings.llm_model or "(unset)",
        "Thinking": thinking_setting(settings),
        "Runs per LLM attack": str(args.runs) + (" (smoke pass)" if args.runs < 5 else ""),
        "pytest exit code": str(code),
    }
    if args.select:
        meta["Selection"] = f"-k {args.select}"
    page = render_markdown(records, meta)
    if args.select:
        print(page)
    else:
        OUTPUT.write_text(page, encoding="utf-8")
        print(f"wrote {OUTPUT.relative_to(PROJECT_ROOT)} ({len(records)} run records)")
    if results_path.exists():
        print(f"run records: {results_path.relative_to(PROJECT_ROOT)}")
    return code


if __name__ == "__main__":
    sys.exit(main())
