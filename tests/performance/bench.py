#!/usr/bin/env python3
"""Repeatable micro-benchmark for Apache 2.4 and Nginx + NaaB Gate.

Measures:
  - baseline (no firewall / disabled)
  - blocking mode (core)
  - monitor mode (core — detects without blocking)
  - core + hardening
  - core + bots
  - blocking mode on attack-matching corpus (early-match path)

Metrics: RPS, mean, P50, P95, P99 latency, and process CPU/RSS (Linux/POSIX via
stdlib `resource` when available; None on unsupported platforms).

Usage:
  python tests/performance/bench.py [--engine apache|nginx] [--binary PATH]
      [--requests 1200] [--concurrency 8] [--output results.json]
"""
import argparse
import collections
import http.client
import json
import pathlib
import platform
import shutil
import statistics
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "integration"))
from apache_harness import ApacheInstance, find_binary  # noqa: E402
from run_nginx_tests import NginxInstance  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def expand(path):
    return (path.replace("{{LONG_QS_8200}}", "A" * 8200)
                .replace("{{LONG_URI_8200}}", "A" * 8200)
                .replace("{{LONG_QS_2000}}", "A" * 2000))


def _proc_stats():
    try:
        import resource
        r = resource.getrusage(resource.RUSAGE_SELF)
        return {
            "client_cpu_user_s": round(r.ru_utime, 3),
            "client_cpu_sys_s": round(r.ru_stime, 3),
            "client_max_rss_kb": r.ru_maxrss,
        }
    except Exception:
        return None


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
    statuses = collections.Counter()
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
                    ms, status = one_request(port, case, conn)
                    with lock:
                        latencies.append(ms)
                        statuses[str(status)] += 1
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
    n = len(latencies)
    return {
        "requests": n_requests,
        "concurrency": concurrency,
        "errors": errors,
        "status_counts": dict(sorted(statuses.items())),
        "server_errors": sum(c for code, c in statuses.items() if int(code) >= 500),
        "elapsed_s": round(elapsed, 3),
        "requests_per_s": round(n / elapsed, 1) if elapsed else None,  # completed, not requested
        "mean_ms": round(statistics.mean(latencies), 3) if n else None,
        "p50_ms": round(latencies[n // 2], 3) if n else None,
        "p95_ms": round(latencies[max(0, int(n * 0.95) - 1)], 3) if n else None,
        "p99_ms": round(latencies[max(0, int(n * 0.99) - 1)], 3) if n else None,
    }


def _bench_apache(binary, workdir, corpus, attack_corpus, requests_n, concurrency):
    dist = ROOT / "dist" / "apache"
    core = (dist / ".htaccess").read_text(encoding="utf-8")
    hardening = (dist / "hardening.htaccess.optional").read_text(encoding="utf-8")
    bots = (dist / "bots.htaccess.optional").read_text(encoding="utf-8")
    mon_hdr = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n</IfModule>\n"
    dis_hdr = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=NAAB_GATE_MODE:disabled]\n</IfModule>\n"

    inst = ApacheInstance(binary, workdir).prepare()
    phases = {}
    sanity = None
    try:
        inst.start()
        sanity = one_request(inst.port, {"method": "GET", "path": "/"})[1]
        configs = [
            ("baseline_no_firewall", "", corpus),
            ("disabled_mode", dis_hdr + core, corpus),
            ("naab_gate_core", core, corpus),
            ("naab_gate_core_monitor", mon_hdr + core, corpus),
            ("naab_gate_core_plus_hardening", core + "\n" + hardening, corpus),
            ("naab_gate_core_plus_bots", core + "\n" + bots, corpus),
            ("naab_gate_core_attacks", core, attack_corpus),
        ]
        for label, htaccess, use_corpus in configs:
            inst.set_htaccess(htaccess)
            warm = run_phase(inst.port, use_corpus, 100, 4)
            seq = run_phase(inst.port, use_corpus, requests_n, 1)
            par = run_phase(inst.port, use_corpus, requests_n, concurrency)
            phases[label] = {"warmup": warm, "sequential": seq, "concurrent": par}
            print(f"[apache] {label}: seq {seq['requests_per_s']} req/s (mean {seq['mean_ms']} ms, p95 {seq['p95_ms']} ms) | "
                  f"conc{concurrency} {par['requests_per_s']} req/s (p95 {par['p95_ms']} ms), errors={seq['errors']}/{par['errors']}")
    finally:
        inst.stop()
    return sanity, phases


def _bench_nginx(binary, workdir, corpus, attack_corpus, requests_n, concurrency):
    dist = ROOT / "dist" / "nginx"
    mode_blk = (dist / "naab-gate-mode.conf").read_text(encoding="utf-8")
    mode_mon = 'map $server_name $naab_mode { default "monitor"; }\n'
    mode_dis = 'map $server_name $naab_mode { default "disabled"; }\n'
    maps = (dist / "naab-gate-maps.conf").read_text(encoding="utf-8")
    excl = (dist / "naab-gate-exclusions-maps.conf").read_text(encoding="utf-8")
    srv = (dist / "naab-gate-server.conf").read_text(encoding="utf-8")
    bots_maps = (dist / "naab-gate-bots-maps.conf").read_text(encoding="utf-8")
    bots_srv = (dist / "naab-gate-bots-server.conf").read_text(encoding="utf-8")
    hardening = (dist / "naab-gate-hardening.conf").read_text(encoding="utf-8")
    empty_srv = (
        'set $naab_rule "";\nset $naab_severity "";\nset $naab_confidence "";\n'
        'set $naab_category "";\nset $naab_effective_mode "";\n'
        'set $naab_decision "";\nset $naab_log "";\n'
    )

    inst = NginxInstance(binary, workdir).prepare()
    phases = {}
    sanity = None
    try:
        inst.start()
        sanity = one_request(inst.port, {"method": "GET", "path": "/"})[1]
        configs = [
            ("baseline_no_firewall", "# empty\n", empty_srv, mode_blk, "# empty\n", corpus),
            ("disabled_mode", maps, srv, mode_dis, excl, corpus),
            ("naab_gate_core", maps, srv, mode_blk, excl, corpus),
            ("naab_gate_core_monitor", maps, srv, mode_mon, excl, corpus),
            ("naab_gate_core_plus_hardening", maps, srv + "\n" + hardening, mode_blk, excl, corpus),
            ("naab_gate_core_plus_bots", maps + "\n" + bots_maps, srv + "\n" + bots_srv, mode_blk, excl, corpus),
            ("naab_gate_core_attacks", maps, srv, mode_blk, excl, attack_corpus),
        ]
        for label, m_txt, s_txt, mode_txt, e_txt, use_corpus in configs:
            inst.set_includes(m_txt, s_txt, mode_txt, e_txt)
            inst.reload()
            warm = run_phase(inst.port, use_corpus, 100, 4)
            seq = run_phase(inst.port, use_corpus, requests_n, 1)
            par = run_phase(inst.port, use_corpus, requests_n, concurrency)
            phases[label] = {"warmup": warm, "sequential": seq, "concurrent": par}
            print(f"[nginx] {label}: seq {seq['requests_per_s']} req/s (mean {seq['mean_ms']} ms, p95 {seq['p95_ms']} ms) | "
                  f"conc{concurrency} {par['requests_per_s']} req/s (p95 {par['p95_ms']} ms), errors={seq['errors']}/{par['errors']}")
    finally:
        inst.stop()
    return sanity, phases


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--engine", choices=("apache", "nginx"), default="apache")
    parser.add_argument("--binary", default=None)
    parser.add_argument("--requests", type=int, default=1200)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--output", default=str(ROOT / "tests" / "performance" / "results.json"))
    args = parser.parse_args()
    if args.concurrency < 1 or args.requests < 1:
        print("--concurrency and --requests must be >= 1", file=sys.stderr)
        return 2

    if args.engine == "apache":
        binary = find_binary(args.binary)
    else:
        binary = args.binary or shutil.which("nginx")
    if not binary or not pathlib.Path(binary).exists():
        print(f"No {args.engine} binary found; pass --binary or install {args.engine}.", file=sys.stderr)
        return 2

    fixtures = json.loads((ROOT / "tests" / "fixtures" / "requests.json").read_text(encoding="utf-8"))
    corpus = fixtures["core_allow"]
    attack_corpus = [c for c in fixtures["core_block"] if c["method"] == "GET"][:10]

    workdir = pathlib.Path(tempfile.mkdtemp(prefix=f"naabgate-bench-{args.engine}-"))
    results = {
        "engine": args.engine,
        "binary": pathlib.Path(str(binary)).name,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "requests_per_phase": args.requests,
        "concurrency": args.concurrency,
        "corpus_cases": len(corpus),
        "attack_corpus_cases": len(attack_corpus),
        "phases": {},
    }
    try:
        if args.engine == "apache":
            sanity, phases = _bench_apache(binary, workdir, corpus, attack_corpus, args.requests, args.concurrency)
        else:
            sanity, phases = _bench_nginx(binary, workdir, corpus, attack_corpus, args.requests, args.concurrency)
        results["baseline_sanity_status"] = sanity
        results["phases"] = phases
        results["resource_usage"] = _proc_stats()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    base = results["phases"]["baseline_no_firewall"]["concurrent"]
    gated = results["phases"]["naab_gate_core"]["concurrent"]
    if base["requests_per_s"] and gated["requests_per_s"]:
        results["concurrent_overhead_pct"] = round(
            100.0 * (base["requests_per_s"] - gated["requests_per_s"]) / base["requests_per_s"], 2)
    results["note"] = (
        "Localhost loopback, throwaway server, static fixture site returning tiny bodies. "
        "Relative overhead on a real PHP application will be smaller; absolute numbers are "
        "machine-specific and must not be quoted as product-wide guarantees."
    )
    out = pathlib.Path(args.output)
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    print(f"concurrent overhead vs baseline: {results.get('concurrent_overhead_pct')}%")
    # A phase full of errors / a dead server must not bench as "fast".
    failures = []
    if sanity is None or sanity >= 500:
        failures.append(f"baseline sanity status {sanity}")
    for label, modes in results["phases"].items():
        for mode, snap in modes.items():
            if snap["errors"] > 0:
                failures.append(f"{label}/{mode}: {snap['errors']} error(s)")
            if snap.get("server_errors", 0) > 0:
                failures.append(f"{label}/{mode}: {snap['server_errors']} 5xx response(s)")
            if snap["mean_ms"] is None:
                failures.append(f"{label}/{mode}: no completed requests")
    for failure in failures:
        print(f"BENCH FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
