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
    parser = argparse.ArgumentParser(description="Compare benchmark JSON snapshots",
                                     allow_abbrev=False)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--current", required=True)
    parser.add_argument("--threshold-pct", type=float, default=20.0,
                        help="mean-latency regression %% that counts as a warning")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="exit 1 on warnings/incomparable inputs (default: warn only)")
    args = parser.parse_args(argv)

    base = json.loads(pathlib.Path(args.baseline).read_text(encoding="utf-8"))
    curr = json.loads(pathlib.Path(args.current).read_text(encoding="utf-8"))

    warnings = []
    if base.get("engine", "apache") != curr.get("engine", "apache"):
        warnings.append(f"engine mismatch: {base.get('engine')} vs {curr.get('engine')}")
    for key in ("requests_per_phase", "concurrency", "corpus_cases"):
        if base.get(key) != curr.get(key):
            warnings.append(f"{key} differs: {base.get(key)} vs {curr.get(key)} (not comparable)")
    base_phases = set(base.get("phases", {}))
    curr_phases = set(curr.get("phases", {}))
    if base_phases != curr_phases:
        warnings.append(
            f"phase set differs: missing in current {sorted(base_phases - curr_phases)}, "
            f"added {sorted(curr_phases - base_phases)}")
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
            delta = _pct_delta(bm, cm)
            if delta is not None and delta > args.threshold_pct:
                warnings.append(f"{phase}/{mode}: mean latency +{delta}% (> {args.threshold_pct}%)")
            rps_delta = _pct_delta(br, cr)
            if rps_delta is not None and rps_delta < -args.threshold_pct:
                warnings.append(f"{phase}/{mode}: RPS {rps_delta}% (< -{args.threshold_pct}%)")
            for label, snap in (("baseline", bp), ("current", cp)):
                if snap.get("errors"):
                    warnings.append(f"{phase}/{mode}: {label} had {snap['errors']} error(s)")
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if warnings and args.fail_on_regression:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
