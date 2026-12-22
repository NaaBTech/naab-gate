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
request count, and concurrency). Recorded as an honest local measurement of the new
modes/unified-gate architecture (`tests/performance/results.local.json`, gitignored).*

| Phase | Sequential mean | Sequential p95 | Concurrent (4) throughput | Concurrent p95 | Errors |
|---|---|---|---|---|---|
| `baseline_no_firewall` | 0.707 ms | 0.943 ms | 3633.8 req/s | 1.388 ms | 0 |
| `disabled_mode` | 1.234 ms | 1.549 ms | 2332.0 req/s | 1.903 ms | 0 |
| `naab_gate_core` | 1.830 ms | 2.263 ms | 1408.8 req/s | 3.714 ms | 0 |
| `naab_gate_core_monitor` | 1.608 ms | 2.024 ms | 1524.4 req/s | 2.983 ms | 0 |
| `naab_gate_core_plus_hardening` | 1.764 ms | 2.230 ms | 1245.9 req/s | 3.993 ms | 0 |
| `naab_gate_core_plus_bots` | 2.055 ms | 2.807 ms | 1160.1 req/s | 4.376 ms | 0 |
| `naab_gate_core_attacks` | 1.213 ms | 1.491 ms | 2244.0 req/s | 2.093 ms | 0 |

Observation: the unified enforcement gate adds per-rule `RewriteCond %{ENV:NAAB_GATE_RULE} ^$`
and `RewriteCond %{ENV:NAAB_GATE_MODE} !^disabled$` guards to support first-match-wins
attribution and `monitor` mode without blocking on later rules. This introduces measurable
overhead in `disabled_mode` (+0.527 ms seq mean vs baseline) and `naab_gate_core`
(+1.123 ms seq mean vs baseline on Apache 2.4.54). Short-circuiting `disabled_mode` safely
(without breaking downstream WordPress rewrite rules via `[L]`) and confirming Linux CI
Apache/Nginx deltas are tracked as follow-up optimization items.
