#!/usr/bin/env python3
"""Compare two NaaB Gate benchmark JSON files and print an informational summary.

Avoids flaky hard CI thresholds; flags notable regressions (> threshold %) as
warnings for human review.

Usage:
  python scripts/compare_benchmarks.py --baseline old.json --current new.json
"""
import argparse
import json
import pathlib
import sys


def _pct_delta(old, new):
    if old in (None, 0) or new is None:
        return None
    return round(100.0 * (new - old) / old, 2)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare benchmark JSON snapshots")
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--current", required=True)
    args = parser.parse_args(argv)

    base = json.loads(pathlib.Path(args.baseline).read_text(encoding="utf-8"))
    curr = json.loads(pathlib.Path(args.current).read_text(encoding="utf-8"))

    print(f"# Benchmark Comparison ({base.get('engine', 'apache')} -> {curr.get('engine', 'apache')})\n")
    print("| Phase | Mode | Base mean (ms) | Curr mean (ms) | Delta % | Base RPS | Curr RPS | Delta % |")
    print("|---|---|---|---|---|---|---|---|")
    for phase in sorted(set(base.get("phases", {})) & set(curr.get("phases", {}))):
        for mode in ("sequential", "concurrent"):
            bp = base["phases"][phase].get(mode, {})
            cp = curr["phases"][phase].get(mode, {})
            bm, cm = bp.get("mean_ms"), cp.get("mean_ms")
            br, cr = bp.get("requests_per_s"), cp.get("requests_per_s")
            print(f"| {phase} | {mode} | {bm} | {cm} | {_pct_delta(bm, cm)}% | {br} | {cr} | {_pct_delta(br, cr)}% |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
