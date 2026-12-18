# Performance

Measured, not claimed. Reproduce with `python tests/performance/bench.py` (same harness as
the integration tests; writes `tests/performance/results.json`).

## Snapshot: 2026-12-18, Apache 2.4.72 (Win64, Apache Lounge), Windows 11, loopback

Method: throwaway Apache on `127.0.0.1`, static fixture site (tiny bodies, no PHP),
35 legitimate corpus requests cycled round-robin, persistent connections per worker,
100-request warm-up discarded, 1200 measured requests per phase, back-to-back phases on
the same instance (only `.htaccess` toggled). Optional-module phases append the
hardening / bots files after the core block.

| Phase | Sequential mean | Sequential p95 | Concurrent (8) throughput | Concurrent p95 | Errors |
|---|---|---|---|---|---|
| Baseline (no firewall) | 0.714 ms | 0.928 ms | 5087 req/s | 1.843 ms | 0 |
| NaaB Gate core | 1.330 ms | 1.705 ms | 3311 req/s | 3.153 ms | 0 |
| Core + hardening | 1.373 ms | 1.695 ms | 3250 req/s | 3.452 ms | 0 |
| Core + bots | 1.431 ms | 1.805 ms | 3357 req/s | 3.243 ms | 0 |

The optional modules add ≤0.1 ms sequential mean over the core alone in this run —
within run-to-run noise. (An earlier 2000-request snapshot measured the core delta at
+0.53 ms; treat the core overhead as ≈0.5–0.6 ms/request on this setup.)

\* *Throughput percentages on a sub-millisecond static-file baseline are dominated by
fixed costs and run-to-run variance (earlier runs of the identical setup measured
30–37% overhead). The stable, interpretable figure is the **absolute sequential delta
≈ 0.5 ms per request** on this binary/machine. On a typical PHP application page
(50–500 ms server time), the same absolute cost is roughly 0.1–1% overhead; on a pure
static origin it will be proportionally larger. Linux results may differ — CI re-runs
this benchmark and publishes its JSON as an artifact; do not quote either number as a
product-wide constant.*

## Where the cost goes

Legitimate traffic evaluates every rule (29 rules × up to 3 conditions) because nothing
matches until the end. Per-directory rewrite also re-runs on internal redirects
(e.g. `DirectoryIndex`), multiplying cost for `/` on index-serving setups. Attack traffic
that matches an early rule is cheaper than legitimate traffic.

## Tuning guidance

- Keep the rule count honest: every added core rule taxes all legitimate traffic. New
  rules must justify themselves in the registry (rationale + corpus).
- Server-config deployments (future Advanced edition) avoid per-directory re-processing
  and internal-redirect re-runs; shared-hosting users cannot have that trade-off removed.
- If a host is CPU-starved, the optional bots module is the first thing to leave out —
  it adds user-agent/referrer evaluations to every request.
- Oversized/attack traffic cost is bounded by NG-015/NG-024 and Apache's own limit
  handling; logging rule IDs (logging.md) adds negligible cost versus the rewrite itself.
