# Performance

Measured, not claimed. Reproduce with `python tests/performance/bench.py` (same harness as
the integration tests; writes `tests/performance/results.json`).

## Snapshot: 2026-12-18, Apache 2.4.72 (Win64, Apache Lounge), Windows 11, loopback

Method: throwaway Apache on `127.0.0.1`, static fixture site (tiny bodies, no PHP),
35 legitimate corpus requests cycled round-robin, persistent connections per worker,
100-request warm-up discarded, 2000 measured requests per phase, back-to-back phases on
the same instance (only `.htaccess` toggled).

| Metric | Baseline (no firewall) | NaaB Gate core | Delta |
|---|---|---|---|
| Sequential mean latency | 0.756 ms | 1.285 ms | **+0.53 ms / request** |
| Sequential p95 | 0.809 ms | 1.528 ms | +0.72 ms |
| Concurrent (8 workers) throughput | 6196 req/s | 3365 req/s | −46% on this static loopback setup* |
| Concurrent p95 | 1.819 ms | 2.905 ms | +1.09 ms |
| Errors | 0 | 0 | — |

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
