"""One real Anthropic API request, to confirm the live configuration works end to end.

    python scripts/ai_smoke_test.py            # dry run: shows what would be sent, makes NO API call
    python scripts/ai_smoke_test.py --yes      # makes exactly ONE billed request

It builds the demo dataset in a temporary database (your data/graph_db is not
touched and the app can keep running), asks one question through the same
code path as the app, validates the answer and prints a pass/fail summary:
model served, any refusal fallback, structured-output parsing, validation
results and token usage. It never generates a report (one request only).
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threatgraph.ai.assistant import ask  # noqa: E402
from threatgraph.ai.client import AIError  # noqa: E402
from threatgraph.ai.evidence import build_evidence  # noqa: E402
from threatgraph.config import load_settings  # noqa: E402
from threatgraph.db import GraphStore  # noqa: E402
from threatgraph.demo import load_demo  # noqa: E402
from threatgraph.detection.engine import load_detections  # noqa: E402

QUESTION = "What happened in this attack?"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--yes", action="store_true", help="actually send the one billed API request")
    args = ap.parse_args()

    settings = load_settings()
    print(f"model: {settings.claude_model} | timeout: {settings.ai_timeout_s:.0f}s | "
          f"refusal fallback: {settings.ai_fallback} | API key set: {settings.ai_configured}")
    if not settings.ai_configured:
        print("FAIL: ANTHROPIC_API_KEY is not set (put it in .env). No request was made.")
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        store = GraphStore(Path(tmp) / "graph_db")
        try:
            t = time.perf_counter()
            load_demo(store, Path(tmp) / "logs")
            dets = load_detections(store)
            pack = build_evidence(store, QUESTION, dets)
            print(f"demo loaded in {time.perf_counter() - t:.1f}s: {len(dets)} findings, "
                  f"{pack.stats['events_citable']} citable events, ~{pack.stats['chars'] // 4:,} evidence tokens")
            if not args.yes:
                print(f"DRY RUN: would ask {QUESTION!r}. Re-run with --yes to send ONE billed request.")
                return 0
            print(f"sending ONE request: {QUESTION!r} ...")
            try:
                ans = ask(store, QUESTION, detections=dets, settings=settings)
            except AIError as exc:
                print(f"FAIL ({exc.kind}): {exc.message}")
                if exc.details:
                    print(f"details: {exc.details}")
                return 1
        finally:
            store.close()

    run = ans.run
    kinds = {}
    for c in ans.claims:
        kinds[c.kind] = kinds.get(c.kind, 0) + 1
    print(f"served by: {run.model} in {run.elapsed_s:.1f}s | usage: {run.usage}")
    print(f"fallback: {run.fallback_note or 'none'}")
    print(f"summary: {ans.summary}")
    print(f"claims by label: {kinds} | recommendations: {len(ans.recommendations)} | "
          f"verified references: {len(ans.references)}")
    for w in ans.warnings:
        print(f"validation: {w}")
    for c in ans.claims:
        for w in c.warnings:
            print(f"  [{c.kind}] {c.text[:80]}... -> {w}")
    ok = bool(ans.claims) and bool(ans.references)
    print("PASS: structured answer parsed and validated" if ok else
          "CHECK: answer parsed but cites no verified evidence - review the output above")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
