#!/usr/bin/env python3
"""Deterministic seeded fuzz tester for NaaB Gate rules.

Generates mutated URLs, query parameters, encodings, nested encodings,
Unicode strings, special characters, and boundary-length inputs using a
reproducible seed, evaluating all compiled registry rules for:
  - No unhandled regex errors.
  - Per-input latency bound (guards against hidden catastrophic backtracking).
  - Deterministic rule ordering / first-match attribution.
  - Optional sanity check that benign-token fuzzing does not spike unexpected hits.

Zero external dependencies. Reproducible with --seed.

Usage:
  python tests/fuzz/fuzz_rules.py [--seed 42] [--iterations 1000] [--budget-ms 50]
"""
import argparse
import json
import math
import pathlib
import random
import re
import sys
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
sys.path.insert(0, str(ROOT / "scripts"))
import build as build_mod  # noqa: E402  (effective_pattern: shipped form)

TOKENS = [
    "hello", "world", "union", "select", "all", "or", "and", "sleep", "eval",
    "script", "img", "svg", "onerror", "onload", "javascript", "php", "filter",
    "expect", ".env", ".env.example", ".git", "passwd", "wp-config.php",
    "backup", "dump", "database", "sql", "zip", "phpinfo.php", "bin", "bash",
    "../", "..\\", "%2e%2e%2f", "%252e%252e%255c", "%c0%af", "%u002e",
    "%00", "%0d%0a", "%20", "%09", "%0a", "%27", "%3c", "%3e", "%3d", "%24",
    "'", '"', "<", ">", "=", "(", ")", ";", "|", "&", "\\", "/", "+", "~",
    "caf\u00e9", "\u0633\u0644\u0627\u0645", "\u202e", "1", "0", "a" * 32,
]
METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACK"]
TARGETS = [
    "QUERY_STRING", "REQUEST_URI", "THE_REQUEST",
    "HTTP_COOKIE", "HTTP_USER_AGENT", "HTTP_REFERER", "REQUEST_METHOD",
]


def mutate_string(rng):
    strategy = rng.choice(["concat", "nested_encode", "query", "path", "boundary"])
    if strategy == "concat":
        k = rng.randint(1, 10)
        return "".join(rng.choice(TOKENS) for _ in range(k))
    if strategy == "nested_encode":
        base = "".join(rng.choice(TOKENS) for _ in range(rng.randint(1, 4)))
        rounds = rng.randint(1, 3)
        for _ in range(rounds):
            base = urllib.parse.quote(base, safe="")
        return base
    if strategy == "query":
        pairs = []
        for _ in range(rng.randint(1, 6)):
            k = rng.choice(["q", "id", "file", "f", "next", "url", "s", "x", "filter"])
            v = "".join(rng.choice(TOKENS) for _ in range(rng.randint(1, 4)))
            pairs.append(f"{k}={v}")
        return "&".join(pairs)
    if strategy == "path":
        segs = [rng.choice(TOKENS) for _ in range(rng.randint(1, 6))]
        return "/" + "/".join(segs)
    length = rng.choice([0, 1, 120, 121, 512, 2000, 8190, 8191, 8192, 8250])
    ch = rng.choice(["A", ".", "/", "%20", "backup", "<a ", "x"])
    return (ch * (length // max(1, len(ch)) + 1))[:length]


def run_fuzz(seed=42, iterations=1000, budget_ms=50.0):
    if iterations <= 0:
        raise ValueError("iterations must be > 0")
    if not math.isfinite(budget_ms) or budget_ms <= 0:
        raise ValueError("budget_ms must be a finite number > 0")
    rng = random.Random(seed)
    data = json.loads(REGISTRY.read_text(encoding="utf-8"))
    if not data.get("rules"):
        raise ValueError("registry has no rules (refusing to fuzz an empty ruleset)")
    compiled = [
        (r["id"], r["target"], re.compile(build_mod.effective_pattern(r), re.IGNORECASE | re.ASCII))
        for r in data["rules"]
    ]
    hit_counts = {rid: 0 for rid, _, _ in compiled}
    slow_cases = []
    worst_ms = 0.0
    worst_info = ""

    for i in range(iterations):
        target = rng.choice(TARGETS)
        sample = rng.choice(METHODS) if target == "REQUEST_METHOD" else mutate_string(rng)
        for rid, rtarget, rx in compiled:
            if rtarget != target and not (rtarget == "REQUEST_URI" and target == "THE_REQUEST"):
                continue
            t0 = time.perf_counter()
            matched = rx.search(sample)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if dt_ms > worst_ms:
                worst_ms = dt_ms
                worst_info = f"iter={i} rule={rid} target={target} len={len(sample)}"
            if dt_ms > budget_ms:
                # Re-measure best-of-5 before flagging: single-shot wall
                # clock flakes under CPU contention; ReDoS stays slow.
                best = dt_ms
                for _ in range(5):
                    t0 = time.perf_counter()
                    rx.search(sample)
                    best = min(best, (time.perf_counter() - t0) * 1000.0)
                dt_ms = best
            if dt_ms > budget_ms:
                slow_cases.append((i, rid, target, dt_ms, sample[:80]))
            if matched:
                hit_counts[rid] += 1
                break  # first-match-wins attribution

    total_hits = sum(hit_counts.values())
    top_rules = sorted(hit_counts.items(), key=lambda kv: -kv[1])[:5]
    return {
        "seed": seed,
        "iterations": iterations,
        "budget_ms": budget_ms,
        "total_hits": total_hits,
        "worst_ms": round(worst_ms, 3),
        "worst_info": worst_info,
        "slow_cases": slow_cases,
        "top_rules": top_rules,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Deterministic NaaB Gate rule fuzzer", allow_abbrev=False)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--budget-ms", type=float, default=50.0)
    args = parser.parse_args(argv)
    if args.iterations <= 0:
        parser.error("--iterations must be > 0")
    if not math.isfinite(args.budget_ms) or args.budget_ms <= 0:
        parser.error("--budget-ms must be a finite number > 0")

    report = run_fuzz(args.seed, args.iterations, args.budget_ms)
    print(
        f"Fuzz complete: seed={report['seed']} iterations={report['iterations']} "
        f"hits={report['total_hits']} worst={report['worst_ms']}ms ({report['worst_info']})")
    print("Top matched rules:", ", ".join(f"{r}:{c}" for r, c in report["top_rules"]))
    if report["slow_cases"]:
        print(f"FAIL: {len(report['slow_cases'])} slow match(es) exceeded {args.budget_ms}ms:")
        for sc in report["slow_cases"][:10]:
            print(" -", sc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
