# Performance

Measured, not claimed. Reproduce with `python tests/performance/bench.py` (supports
`--engine apache` and `--engine nginx`, plus `disabled_mode`, `naab_gate_core_monitor`,
and `naab_gate_core_attacks` phases, and POSIX CPU/RSS stats where supported; writes JSON).
Compare two runs informationally with:

```bash
python scripts/compare_benchmarks.py --baseline tests/performance/results.json --current results.new.json
```

Linux CI runs both Apache and Nginx benchmarks and uploads JSON artifacts for trend review.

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

## Unreleased v1.1 local snapshot: Apache 2.4.54 (Win64), 400 req/phase, concurrency 4

*Not directly comparable to the Apache 2.4.72 snapshot above (different binary version,
request count, and concurrency). Before vs after below ARE directly comparable (same
Apache 2.4.54 binary, same machine, 400 req/phase, concurrency 4).*

### Before vs after `[S=N]` short-circuit & redundant-condition cleanup

| Phase | Before seq mean | After seq mean | Seq delta | Before conc (4) RPS | After conc (4) RPS | RPS delta |
|---|---:|---:|---:|---:|---:|---:|
| `baseline_no_firewall` | 0.707 ms | 0.773 ms | +9.34% | 3633.8 | 3416.6 | -5.98% |
| `disabled_mode` | 1.234 ms | 1.026 ms | -16.86% | 2332.0 | 2281.2 | -2.18% |
| `naab_gate_core` | 1.830 ms | 1.424 ms | -22.19% | 1408.8 | 1722.9 | +22.30% |
| `naab_gate_core_monitor` | 1.608 ms | 1.479 ms | -8.02% | 1524.4 | 1818.7 | +19.31% |
| `naab_gate_core_plus_hardening` | 1.764 ms | 1.539 ms | -12.76% | 1245.9 | 1840.0 | +47.68% |
| `naab_gate_core_plus_bots` | 2.055 ms | 1.688 ms | -17.86% | 1160.1 | 1693.1 | +45.94% |
| `naab_gate_core_attacks` | 1.213 ms | 0.775 ms | -36.11% | 2244.0 | 3986.2 | +77.64% |

The Apache generator now emits a single `disabled` guard with `[S=len(rules)+2]` (skipping
only NaaB Gate's own rules + enforcement gates while preserving downstream WordPress/app
rewrites — unlike `[L]`), removes the 2 redundant `disabled` `RewriteCond`s from every
rule and enforcement gate (62 fewer `RewriteCond` evaluations per legitimate request),
and adds `[S=remaining]` on early rule matches. Linux CI Apache/Nginx benchmark deltas
remain to be confirmed once the branch is pushed.
