#!/usr/bin/env python3
"""Repeatable micro-benchmark: Apache baseline vs Apache + NaaB Gate core.

Methodology (recorded in the JSON output):
  - Same throwaway Apache 2.4 instance, same machine, back-to-back phases.
  - Corpus: the legitimate-request fixtures (core_allow) cycled round-robin;
    these return 200/404 on the fixture site and never match a rule.
  - Sequential phase + fixed-concurrency phase per configuration.
  - Persistent (keep-alive) connections per worker, like real browser/API traffic.
  - One warm-up batch (discarded) per configuration before measuring.
Results are written to tests/performance/results.json. Numbers describe
this machine/binary only; do not quote them as universal product claims.

Usage:
  python tests/performance/bench.py [--binary PATH] [--requests N] [--concurrency C]
"""
import argparse
import http.client
import json
import pathlib
import shutil
import statistics
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "integration"))
from apache_harness import ApacheInstance, find_binary  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def expand(path):
    return (path.replace("{{LONG_QS_8200}}", "A" * 8200)
                .replace("{{LONG_URI_8200}}", "A" * 8200)
                .replace("{{LONG_QS_2000}}", "A" * 2000))


def one_request(port, case, conn=None):
    own = conn is None
    if own:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        headers = dict(case.get("headers", {}))
        if case.get("body") is not None:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        t0 = time.perf_counter()
        conn.request(case["method"], expand(case["path"]), body=case.get("body"), headers=headers)
        resp = conn.getresponse()
        resp.read()
        return (time.perf_counter() - t0) * 1000.0, resp.status
    finally:
        if own:
            conn.close()


def run_phase(port, corpus, n_requests, concurrency):
    latencies = []
    errors = 0
    lock = threading.Lock()
    idx = {"i": 0}

    def worker(count):
        nonlocal errors
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        try:
            for _ in range(count):
                with lock:
                    i = idx["i"]
                    idx["i"] += 1
                case = corpus[i % len(corpus)]
                try:
                    ms, _status = one_request(port, case, conn)
                    with lock:
                        latencies.append(ms)
                except Exception:
                    with lock:
                        errors += 1
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        finally:
            conn.close()

    per_worker = [n_requests // concurrency] * concurrency
    for j in range(n_requests % concurrency):
        per_worker[j] += 1
    threads = [threading.Thread(target=worker, args=(c,)) for c in per_worker if c]
    start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - start
    latencies.sort()
    return {
        "requests": n_requests,
        "concurrency": concurrency,
        "errors": errors,
        "elapsed_s": round(elapsed, 3),
        "requests_per_s": round(n_requests / elapsed, 1) if elapsed else None,
        "mean_ms": round(statistics.mean(latencies), 3) if latencies else None,
        "p50_ms": round(latencies[len(latencies) // 2], 3) if latencies else None,
        "p95_ms": round(latencies[max(0, int(len(latencies) * 0.95) - 1)], 3) if latencies else None,
        "p99_ms": round(latencies[max(0, int(len(latencies) * 0.99) - 1)], 3) if latencies else None,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=None)
    parser.add_argument("--requests", type=int, default=1200)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--output", default=str(ROOT / "tests" / "performance" / "results.json"))
    args = parser.parse_args()
    if args.concurrency < 1:
        print("--concurrency must be >= 1", file=sys.stderr)
        return 2

    binary = find_binary(args.binary)
    if not binary or not pathlib.Path(binary).exists():
        print("No Apache binary found; pass --binary or install apache2/httpd.", file=sys.stderr)
        return 2
    fixtures = json.loads((ROOT / "tests" / "fixtures" / "requests.json").read_text(encoding="utf-8"))
    corpus = fixtures["core_allow"]
    core = (ROOT / "dist" / "apache" / ".htaccess").read_text(encoding="utf-8")
    hardening = (ROOT / "dist" / "apache" / "hardening.htaccess.optional").read_text(encoding="utf-8")
    bots = (ROOT / "dist" / "apache" / "bots.htaccess.optional").read_text(encoding="utf-8")

    workdir = pathlib.Path(tempfile.mkdtemp(prefix="naabgate-bench-"))
    inst = ApacheInstance(binary, workdir).prepare()
    import platform as _platform
    results = {"binary": pathlib.Path(str(binary)).name,
               "platform": _platform.platform(), "python": _platform.python_version(),
               "requests_per_phase": args.requests,
               "concurrency": args.concurrency, "corpus_cases": len(corpus), "phases": {}}
    try:
        inst.start()
        version = one_request(inst.port, {"method": "GET", "path": "/"})
        results["baseline_sanity_status"] = version[1]
        for label, htaccess in [("baseline_no_firewall", ""), ("naab_gate_core", core),
                                ("naab_gate_core_plus_hardening", core + "\n" + hardening),
                                ("naab_gate_core_plus_bots", core + "\n" + bots)]:
            inst.set_htaccess(htaccess)
            run_phase(inst.port, corpus, 100, 4)  # warm-up, discarded
            seq = run_phase(inst.port, corpus, args.requests, 1)
            par = run_phase(inst.port, corpus, args.requests, args.concurrency)
            results["phases"][label] = {"sequential": seq, "concurrent": par}
            print(f"{label}: seq {seq['requests_per_s']} req/s (p95 {seq['p95_ms']} ms) | "
                  f"conc{args.concurrency} {par['requests_per_s']} req/s (p95 {par['p95_ms']} ms), errors={seq['errors']}/{par['errors']}")
    finally:
        inst.stop()
        shutil.rmtree(workdir, ignore_errors=True)

    base = results["phases"]["baseline_no_firewall"]["concurrent"]
    gated = results["phases"]["naab_gate_core"]["concurrent"]
    if base["requests_per_s"] and gated["requests_per_s"]:
        results["concurrent_overhead_pct"] = round(
            100.0 * (base["requests_per_s"] - gated["requests_per_s"]) / base["requests_per_s"], 2)
    results["note"] = ("Localhost loopback, throwaway Apache, static fixture site returning tiny bodies. "
                       "Relative overhead on a real PHP application will be smaller; absolute numbers are "
                       "machine-specific and must not be quoted as product-wide guarantees.")
    out = pathlib.Path(args.output)
    out.write_text(json.dumps(results, indent=2), encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    print(f"concurrent overhead vs baseline: {results.get('concurrent_overhead_pct')}%")
    return 0


if __name__ == "__main__":
    sys.exit(main())
