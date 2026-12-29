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

Legitimate traffic evaluates every core rule (30 core rules in 1.1.2, + 3 optional
bots rules when that module is enabled; 29 core at the measured snapshot × up to 3 conditions) because nothing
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

## v1.1.0 local snapshot: Apache 2.4.54 (Win64), 400 req/phase, concurrency 4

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
were later confirmed on the merged v1.1 tree by Linux CI; the 1.1.1/1.1.2
rulesets are larger (`.htaccess` grew from 23269 bytes at 1.1.0 to 35606 at
1.1.1 and about 55 KB at 1.1.2) and have not been re-benchmarked, so treat
all figures on this page as dated snapshots, not current-tree measurements.
Nginx disabled-mode overhead in particular is unverified for 1.1.2 because
Nginx still evaluates every map regex in disabled mode.

### Root-cause decomposition of `disabled_mode` (Apache 2.4.54, 1200 req x 3 runs, conc 8)

| Phase | Seq mean median [range] | P95 | P99 | Conc (8) RPS median [range] | Delta vs no `.htaccess` |
|---|---:|---:|---:|---:|---:|
| `baseline_no_htaccess` | 0.831 ms [0.773..0.887] | 1.038 ms | 1.458 ms | 5299.7 [5264.4..5304.7] | — |
| `empty_htaccess` | 0.852 ms [0.797..0.960] | 1.045 ms | 1.908 ms | 5057.4 [4378.6..5522.2] | +0.021 ms |
| `disabled_header_only` | 0.978 ms [0.953..1.072] | 1.238 ms | 16.549 ms | 4740.3 [4607.1..4987.7] | +0.147 ms |
| `disabled_mode_full_core` | 1.294 ms [1.196..1.311] | 1.672 ms | 2.466 ms | 3943.1 [3822.7..4035.6] | +0.463 ms |
| `naab_gate_core` | 1.594 ms [1.555..1.681] | 2.113 ms | 3.417 ms | 2763.7 [2500.1..2779.7] | +0.763 ms |
| `naab_gate_core_monitor` | 1.566 ms [1.566..1.636] | 2.183 ms | 2.825 ms | 2236.7 [2182.6..2754.1] | +0.735 ms |
| `naab_gate_core_plus_hardening` | 1.722 ms [1.686..1.744] | 2.250 ms | 12.563 ms | 2567.0 [2424.5..2575.5] | +0.891 ms |
| `naab_gate_core_plus_bots` | 1.775 ms [1.668..1.790] | 2.265 ms | 15.917 ms | 2335.7 [2232.6..2336.0] | +0.944 ms |
| `naab_gate_core_attacks` | 1.023 ms [0.972..1.126] | 1.409 ms | 1.768 ms | 5165.5 [5111.0..5391.3] | +0.192 ms |

Breakdown of the +0.463 ms `disabled_mode_full_core` cost on Apache 2.4.54: +0.021 ms
(5%) is stat/opening an empty `.htaccess`; +0.126 ms (27%) is `RewriteEngine On` + the
mode-setting rule; and +0.316 ms (68%) is Apache re-parsing the full `.htaccess` file on
every request even when `[S=N]` skips rule evaluation. Only removing the block or moving
to server/VHost config eliminates per-request `.htaccess` parsing.

### `.htaccess` vs server/VHost deployment model

| Deployment | Per-request parsing | Works on shared hosting? | Current status |
|---|---|---|---|
| `.htaccess` (default) | Apache re-reads and parses `.htaccess` on every request (and on internal redirects) | Yes (no root required) | Default & verified |
| Server / `<VirtualHost>` config | Parsed once at server start/reload (avoids `.htaccess` stat/parse overhead) | No (requires admin access) | Conceptual advantage; unbenchmarked in this repo |

NaaB Gate keeps `.htaccess` as the default Apache deployment model for shared-hosting
backward compatibility. Nginx `disabled`-mode overhead (including lazy `map` evaluation)
remains **unverified** and must be measured on Linux CI.
