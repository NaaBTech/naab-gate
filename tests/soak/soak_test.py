#!/usr/bin/env python3
"""Configurable production-like soak test runner for NaaB Gate.

Sends a controlled mix of realistic benign requests (tests/corpus/benign.json)
and suspicious probes (tests/corpus/malicious.json) against a target HTTP
endpoint for a configurable duration and concurrency, recording:
  - Total requests, errors, status-code breakdown.
  - Unexpected blocks (benign returning 403) and missed attacks (non-403 in blocking mode).
  - Latency percentiles (mean, P50, P95, P99).
  - Optional server log-file byte growth during the run.

Safety: only run against authorized staging/local test servers. Never point at
production sites without explicit owner authorization.

Usage:
  python tests/soak/soak_test.py --base-url http://127.0.0.1:8080 \
      --duration-s 60 --concurrency 4 --mode blocking --output soak-report.json
"""
import argparse
import collections
import http.client
import json
import pathlib
import random
import statistics
import sys
import threading
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
BENIGN = ROOT / "tests" / "corpus" / "benign.json"
MALICIOUS = ROOT / "tests" / "corpus" / "malicious.json"


def _expand(path):
    return path.replace("{{LONG_8200}}", "A" * 8200)


# Malicious corpus IDs that are known, documented signature gaps; missed
# attacks outside this set fail the soak verdict.
KNOWN_FN_IDS = frozenset()


def run_soak(base_url, duration_s=30, concurrency=4, attack_ratio=0.1,
             mode="blocking", seed=42, log_file=None):
    if not 0.0 < attack_ratio < 1.0:
        raise ValueError(
            "attack_ratio must be within (0, 1): 0 or 1 would leave one "
            "traffic class untested and pass vacuously")
    if duration_s < 1 or concurrency < 1:
        raise ValueError("duration_s and concurrency must be >= 1")
    if mode not in ("blocking", "monitor", "disabled"):
        raise ValueError(f"unknown mode {mode!r}")
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("base_url must be an http(s) URL with a hostname")
    if parsed.username or parsed.password:
        raise ValueError("base_url must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not contain a query string or fragment")
    path_prefix = parsed.path.rstrip("/")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"

    def load_cases(path):
        def reject(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError(f"{path}: duplicate JSON key {key!r}")
                obj[key] = value
            return obj
        cases = json.loads(path.read_text(encoding="utf-8"),
                           object_pairs_hook=reject)["cases"]
        if not cases:
            raise ValueError(f"{path}: empty corpus would pass vacuously")
        return cases
    benign = load_cases(BENIGN)
    malicious = load_cases(MALICIOUS)
    log_path = pathlib.Path(log_file) if log_file else None
    log_start = log_path.stat().st_size if (log_path and log_path.exists()) else 0

    lock = threading.Lock()
    latencies = []
    statuses = collections.Counter()
    errors = 0
    benign_total = benign_blocked = 0
    mal_total = mal_blocked = 0
    server_errors = 0
    unexpected_fp = []
    unexpected_fp_counts = collections.Counter()
    missed_attacks = []
    missed_attack_counts = collections.Counter()
    missed_attack_meta = {}
    stop_at = time.monotonic() + duration_s

    def make_conn():
        cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
        return cls(host, port, timeout=10)

    def worker(worker_id):
        nonlocal errors, benign_total, benign_blocked, mal_total, mal_blocked, server_errors
        rng = random.Random(seed + worker_id)
        conn = make_conn()
        try:
            while time.monotonic() < stop_at:
                is_attack = rng.random() < attack_ratio
                case = rng.choice(malicious if is_attack else benign)
                t0 = time.perf_counter()
                try:
                    conn.request(case.get("method", "GET"), path_prefix + _expand(case["path"]), headers=case.get("headers", {}))
                    resp = conn.getresponse()
                    resp.read()
                    ms = (time.perf_counter() - t0) * 1000.0
                    code = resp.status
                    with lock:
                        latencies.append(ms)
                        statuses[str(code)] += 1
                        if code >= 500:
                            server_errors += 1
                        # expected_detect is authoritative: a corpus case
                        # documented as undetectable must not count as a
                        # missed attack, and vice versa.
                        if case.get("expected_detect", is_attack):
                            mal_total += 1
                            if code == 403:
                                mal_blocked += 1
                            elif mode == "blocking":
                                cid = case["id"]
                                missed_attack_counts[cid] += 1
                                if cid not in missed_attack_meta:
                                    missed_attack_meta[cid] = {
                                        "id": cid,
                                        "category": case.get("category"),
                                        "method": case.get("method", "GET"),
                                        "path": case["path"],
                                        "status": code,
                                        "notes": case.get("notes", ""),
                                    }
                                if len(missed_attacks) < 20:
                                    missed_attacks.append({
                                        "id": cid,
                                        "status": code,
                                        "path": case["path"],
                                    })
                        else:
                            benign_total += 1
                            if code == 403:
                                benign_blocked += 1
                                cid = case["id"]
                                unexpected_fp_counts[cid] += 1
                                if len(unexpected_fp) < 20:
                                    unexpected_fp.append({
                                        "id": cid,
                                        "app": case.get("app"),
                                        "status": code,
                                        "path": case["path"],
                                    })
                except Exception:
                    with lock:
                        errors += 1
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = make_conn()
                    time.sleep(0.05)  # backoff: a dead server must not hot-loop
        finally:
            conn.close()

    t_start = time.monotonic()
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = max(0.001, time.monotonic() - t_start)

    latencies.sort()
    total = len(latencies)
    log_end = log_path.stat().st_size if (log_path and log_path.exists()) else 0

    return {
        "base_url": base_url,
        "mode": mode,
        "duration_s_configured": duration_s,
        "elapsed_s": round(elapsed, 3),
        "concurrency": concurrency,
        "attack_ratio": attack_ratio,
        "seed": seed,
        "requests_completed": total,
        "errors": errors,
        "requests_per_s": round(total / elapsed, 1),
        "status_counts": dict(sorted(statuses.items())),
        "benign_total": benign_total,
        "benign_blocked": benign_blocked,
        "server_errors": server_errors,
        "malicious_total": mal_total,
        "malicious_blocked": mal_blocked,
        "malicious_unblocked": mal_total - mal_blocked,
        "missed_attack_breakdown": [
            {**missed_attack_meta[cid], "count": cnt}
            for cid, cnt in missed_attack_counts.most_common()
        ],
        "missed_attack_samples": missed_attacks,
        "unexpected_fp_counts": dict(unexpected_fp_counts.most_common()),
        "unexpected_fp_samples": unexpected_fp,
        "mean_ms": round(statistics.mean(latencies), 3) if latencies else None,
        "p50_ms": round(latencies[total // 2], 3) if latencies else None,
        "p95_ms": round(latencies[max(0, int(total * 0.95) - 1)], 3) if latencies else None,
        "p99_ms": round(latencies[max(0, int(total * 0.99) - 1)], 3) if latencies else None,
        "log_growth_bytes": (log_end - log_start) if log_path else None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Configurable NaaB Gate soak test runner", allow_abbrev=False)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--duration-s", type=int, default=30)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--attack-ratio", type=float, default=0.1)
    parser.add_argument("--mode", choices=("blocking", "monitor", "disabled"), default="blocking")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--log-file", default=None)
    parser.add_argument("--output", default=None)
    args = parser.parse_args(argv)

    if args.duration_s < 1 or args.concurrency < 1:
        print("duration-s and concurrency must be >= 1", file=sys.stderr)
        return 2
    if not 0.0 < args.attack_ratio < 1.0:
        print("attack-ratio must be within (0, 1)", file=sys.stderr)
        return 2
    try:
        report = run_soak(
            args.base_url, args.duration_s, args.concurrency,
            args.attack_ratio, args.mode, args.seed, args.log_file)
    except ValueError as exc:
        print(f"invalid soak configuration: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    if args.output:
        pathlib.Path(args.output).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    # Verdict: a soak that completed nothing, errored, false-blocked benign
    # traffic, or missed undocumented attacks is a FAILURE, never a pass.
    failures = []
    if report["requests_completed"] == 0:
        failures.append("no requests completed (server unreachable?)")
    if report["errors"] > 0:
        failures.append(f"{report['errors']} request error(s)")
    if report["benign_blocked"] > 0:
        failures.append(f"{report['benign_blocked']} benign request(s) blocked (FP)")
    if report["server_errors"] > 0:
        failures.append(f"{report['server_errors']} 5xx response(s) (server/config error)")
    if report["benign_total"] == 0 or report["malicious_total"] == 0:
        failures.append(
            f"one traffic class never ran (benign={report['benign_total']}, "
            f"malicious={report['malicious_total']}); increase duration")
    if args.mode in ("monitor", "disabled") and report["malicious_blocked"] > 0:
        failures.append(
            f"{report['malicious_blocked']} attack request(s) returned 403 in "
            f"{args.mode} mode (must never block)")
    if args.mode == "blocking":
        missed = [b["id"] for b in report["missed_attack_breakdown"]
                  if b["id"] not in KNOWN_FN_IDS]
        if missed:
            failures.append(f"missed attack case(s): {missed}")
    for failure in failures:
        print(f"SOAK FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
