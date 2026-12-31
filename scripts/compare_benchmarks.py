#!/usr/bin/env python3
"""Compare two NaaB Gate benchmark JSON files and print an informational summary.

Avoids flaky hard CI thresholds; flags notable regressions (> threshold %) as
warnings for human review.

Usage:
  python scripts/compare_benchmarks.py --baseline old.json --current new.json
"""
import argparse
import json
import math
import pathlib
import sys


def _pct_delta(old, new):
    if not _finite(old) or not _finite(new) or old == 0:
        return None
    return round(100.0 * (new - old) / old, 2)


def _finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


def _load(path):
    def reject(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"{path}: duplicate JSON key {key!r}")
            obj[key] = value
        return obj
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=reject)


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

    if not math.isfinite(args.threshold_pct) or args.threshold_pct < 0:
        print("--threshold-pct must be a finite number >= 0", file=sys.stderr)
        return 2
    try:
        base = _load(args.baseline)
        curr = _load(args.current)
    except (OSError, ValueError) as exc:
        print(f"cannot read benchmark JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(base, dict) or not isinstance(curr, dict):
        print("benchmark JSON roots must be objects", file=sys.stderr)
        return 2

    warnings = []
    if base.get("engine", "apache") != curr.get("engine", "apache"):
        warnings.append(f"engine mismatch: {base.get('engine')} vs {curr.get('engine')}")
    for key in ("requests_per_phase", "concurrency", "corpus_cases"):
        if base.get(key) != curr.get(key):
            warnings.append(f"{key} differs: {base.get(key)} vs {curr.get(key)} (not comparable)")
    base_phases = set(base.get("phases", {})) if isinstance(base.get("phases"), dict) else set()
    curr_phases = set(curr.get("phases", {})) if isinstance(curr.get("phases"), dict) else set()
    if not base_phases or not curr_phases:
        warnings.append("empty/missing phases in baseline or current (nothing comparable)")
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
            if not isinstance(bp, dict) or not isinstance(cp, dict) or not bp or not cp:
                warnings.append(f"{phase}/{mode}: missing snapshot in baseline or current")
                continue
            for metric in ("mean_ms", "p95_ms", "requests_per_s"):
                for label, snap in (("baseline", bp), ("current", cp)):
                    if not _finite(snap.get(metric)):
                        warnings.append(
                            f"{phase}/{mode}: {label} {metric} missing/non-finite "
                            f"({snap.get(metric)!r})")
            p95_delta = _pct_delta(bp.get("p95_ms"), cp.get("p95_ms"))
            if p95_delta is not None and p95_delta > args.threshold_pct:
                warnings.append(f"{phase}/{mode}: p95 latency +{p95_delta}% (> {args.threshold_pct}%)")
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
                if snap.get("server_errors"):
                    warnings.append(f"{phase}/{mode}: {label} had {snap['server_errors']} 5xx response(s)")
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if warnings and args.fail_on_regression:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
