# Development Status

_Last updated: 2026-12-22 (comprehensive v1.1 improvements on local branch `feature/v1.1-comprehensive-improvements`). Verify hashes/runs live before acting._

| Field | Value |
|---|---|
| Current published version | `1.0.0` (stable, published: tag `v1.0.0` + GitHub Release; repository is **public**) |
| Release tag | `v1.0.0` → annotated tag object `f45d6d49729f473dbd0d94893e8097bd79820939`, target commit `9057be72fada9f0fc866b1e4b9779ce3f0903377` (rc.2 tag `v0.1.0-rc.2` → `836cf59…` preserved) |
| GitHub Release | https://github.com/NaaBTech/naab-gate/releases/tag/v1.0.0 (stable Release; assets: `naab-gate-1.0.0-apache.zip`, `SHA256SUMS` — 90062 bytes, SHA-256 `16935fda801618e494c39634d41c877d3b9a6ab95e8987d54687af2c8a513c9b`, download-verified) |
| Main commit (current) | `1b2bdea` (merge of PR #21 — `CHANGELOG.md` aligned with empty `[Unreleased]`, `[1.0.0]`, `[0.1.0-rc.2]`) |
| Active development branch | `feature/v1.1-comprehensive-improvements` (based on `main` @ `1b2bdea`, **local only — not pushed**) |
| Default branch | `main` (public, PVR, secret scanning, push protection, Dependabot alerts & security updates, branch protection enabled) |
| Latest verified CI runs (on `main`/`v1.0.0`) | `v1.0.0` @ `9057be7`: CI `50745004015` success, CodeQL `50744725320` success (39/39 unit, 309/309 Apache, 290/290 Nginx) |

## Verification baseline — `feature/v1.1-comprehensive-improvements` (local, exact values)

- Build consistency: PASS (`python scripts/build.py --check`, 32 rules: 29 core, 3 bots, 0 Nginx exclusions)
- Nginx exclusions check: PASS (`python scripts/nginx_exclusions.py --check`; subpath boundary fix `(?:/.*|$)` verified)
- Unit tests: **58 passed, 2 skipped** (`60` total, 1.142 s; symlink + POSIX non-root readonly dir tests skipped on Windows, ready for Linux CI)
- Regex safety: PASS (`check_regex_safety.py --budget-ms 50`; worst `NG-006` 20.95 ms / 50 ms)
- Fuzz testing: PASS (`fuzz_rules.py --seed 42 --iterations 1000 --budget-ms 50`; 165 hits, worst `NG-027` 12.524 ms / 50 ms)
- Independent rule evaluation: PASS (`evaluate_rules.py --fail-on-fp`; **`TP=59 TN=60 FP=0 FN=1 precision=1.0 recall=0.9833 fpr=0.0`**; `MAL-012` fixed by `NG-003`; documented FN gap: `MAL-059`)
- Documentation links: PASS (`python scripts/check_links.py`; 114 relative links, 0 broken)
- Metadata consistency: PASS (`python scripts/validate_metadata.py`; `registry_version=1.0.0`)
- Release package verify: PASS (`python scripts/package_release.py --verify`; 126564 bytes, SHA-256 `4c76ca2c5ca96140f20e1392ab5fa17d74fe1ec19ed8c57c1737d2892e898cc1`, extraction + round-trip PASS)
- Workflow YAML parse: PASS (all 4 files: `ci.yml`, `release-validate.yml`, `scheduled.yml`, `soak-scheduled.yml`)
- Apache integration: **325/325 PASS** — Apache 2.4.54 (Win64, local; includes `[modes]`, `[S=N]` downstream rewrite preservation, `REDIRECT_NAAB_GATE_*` scoped exclusion/monitor/disabled across `index.html` internal redirects, JSON logging redaction/escaping)
- Apache 2.4.54 + PHP 8.3.36 (CGI, front-controller + `naabgate_json_cgi`): **15/15 PASS** (blocking, `MAL-012`, POST JSON body passthrough, monitor, disabled `[S=N]`, scoped exclusion `/search/` vs `/other/`, scoped monitor, scoped disabled, invalid mode fail-safe, zero secret leakage, 8 valid JSON events, exact `NG-003`/`would_block`/`monitor`/`high`/`sql-injection` coalescing via `redirect_*`).
- Apache benchmark before/after (`2.4.54`, 400 req/phase, conc 4): `disabled_mode` 1.234 → **1.026 ms** (-16.86%), `naab_gate_core` 1.830 → **1.424 ms** (-22.19%), `naab_gate_core_monitor` 1.608 → **1.479 ms** (-8.02%), `core+bots` 2.055 → **1.688 ms** (-17.86%), `core_attacks` 1.213 → **0.775 ms** (-36.11%, +77.64% conc RPS)
- Apache `disabled_mode` root-cause benchmark (`2.4.54`, 1200 req × 3 runs, conc 8): `baseline_no_htaccess` 0.831 ms, `empty_htaccess` 0.852 ms (+0.021 ms), `disabled_header_only` 0.978 ms (+0.147 ms), `disabled_mode_full_core` 1.294 ms (+0.463 ms — 68% is Apache re-parsing `.htaccess` per request), `naab_gate_core` 1.594 ms, `naab_gate_core_attacks` 1.023 ms.
- Apache 30s controlled soak (final build, with JSON security log): 51380 req in 30.01 s (`1712.1 req/s`), 0 errors, 46200 benign (`0` blocked), 5180 malicious (`5110` blocked, `70` unblocked = 100% `MAL-059` only), `log_growth_bytes: 1403735` (5110 valid JSON lines), mean 2.33 ms, p50 2.22 ms, p95 3.218 ms, p99 3.823 ms
- **Not executed locally (no Docker / WSL distro / Nginx binary installed):** `tests/integration/run_nginx_tests.py`, Nginx `bench.py`, PHP-under-Apache live integration (PHP 8.3.36 CLI present, not wired in static harness), and remote Linux CI / CodeQL runs (branch not pushed).
- WordPress staging (prior baseline): WP 7.2 / PHP 8.3.36 — 56 recorded flows, 0 confirmed FP; WooCommerce 11.4.1 PASS in staging.

## Completed milestones

- [x] Comparative research + ADR + independent 29-rule core (rc.1 baseline `e12777f`)
- [x] Three independent audit remediation rounds (installer safety, harness TypesConfig, NG-017/026, HSTS, BOM)
- [x] Real WordPress/WooCommerce staging validation + FP/LiteSpeed/parity research docs
- [x] Persian documentation set completed (summary fidelity)
- [x] PR #1 merged to `main`; `main` set as default branch
- [x] rc.2 tag + private GitHub Pre-release with verified assets/checksums
- [x] Persistent memory: `AGENTS.md`, this roadmap/status pair
- [x] Plugin-category staging: CF7 6.2.6 / Yoast 29.1 / WP Super Cache 3.1.7 / UpdraftPlus 1.26.17
      ZIP-installed via WP UI and activated; CF7 submission validated (mail_failed only from missing local MTA); synthetic 810-request volume pass with 0 blocks/rule hits
- [x] Wordfence 9.2.1 + GeneratePress 3.6.1 theme ZIP transactions; CF7/GeneratePress overwrite-confirmation
      updates completed; Chromium editor load (zero blocks); UpdraftPlus backupnow progresses via AJAX polls/resumption (completion not observed in staging window)

## In-progress milestones

- [x] `qa/1.0.0-readiness`: CI hardening (doc-link validation, packaging validation,
      weekly scheduled workflow, current action majors) — merged via PR #2 (`b197b87`),
      verified on `main` (build/unit/links/package/integration + Linux CI run `50270219101`).
- [x] `qa/1.0.0-wp-plugin-validation`: plugin-category staging + synthetic volume pass +
      optional-module bench phases — merged via PR #4 (`0258ce7`).
- [x] `qa/1.0.0-wp-browser-plugin-flows`: Wordfence/theme ZIP transactions, CF7 update
      probe, WPSC settings, UpdraftPlus backupnow contract, Chromium editor load —
      merged via PR #5 (`2f5bdb5`).
- [x] `qa/1.0.0-browser-editing-backup`: browser title typing + Save draft (REST-verified),
      UpdraftPlus backup polling/resumption (completion not observed) — merged via PR #7 (`9a09d95`).
- [x] `qa/1.0.0-deep-browser-upgrade`: deep block-content browser editing, ZIP update-transaction
      completion evidence, Wordfence scan stepping, UpdraftPlus backup progression — merged via PR #8 (`6727e6f`).
- [x] `qa/nginx-edition`: generated Nginx maps/server edition from the canonical registry,
      real-Nginx suite (238 checks), CI job, EN/FA docs + ADR — merged via PR #9 (`18a0c85`).
- [x] `qa/deep-audit-fixes`: full-project deep audit fixes (installer OSError handling,
      registry config-injection validation, link-checker target parsing, stale counts) — merged via PR #10 (`2a0d75f`).
- [x] `qa/simple-ux`: interactive installer mode, EN/FA simple guides, README simplest-path box — merged via PR #11 (`c4364f5`).
- [x] `release/1.0.0`: stable version alignment, full verification, tag + GitHub Release — merged via PR #12 (`3dac636`), tagged `v1.0.0`, published (assets download-verified).
- [x] `qa/fix-release-package-nginx`: include dist/nginx files in the release package file list (post-release asset correction, re-uploaded + download-verified) — merged via PR #13 (`fea8fef`).
- [x] `qa/final-audit-public`: deep final audit — package completeness/determinism (simple guides + Nginx docs, LF normalization, fixed zip creator system, symlink refusal), installer mixed-EOL fail-closed + clean core-source errors, `registry_version` format validation, stale-doc alignment (roadmap/security/contributing/README), `.gitattributes` LF pinning; then repo configuration (description/topics/homepage, vulnerability reporting) and the public flip — merged via PR #14 (`dc6ba2f`); repository made **public** 2026-12-20, PVR enabled.
- [x] `qa/naab-casing`: marker brand spelling `NAAB` → `NaaB` in generated blocks (installer accepts legacy `NAAB` blocks, refuses mixed-spelling BEGIN/END), EN/FA docs aligned — merged via PR #15 (`5d2803f`), release asset rebuilt + download-verified.
- [x] `qa/naab-gate-spelling`: owner refinement — display name `NaaB Gate` throughout prose; generated machine markers uppercase `NAAB GATE`, EN/FA docs aligned — merged via PR #16 (`8c852b4`), release asset rebuilt + download-verified.
- [x] `qa/remove-hybrid-spelling`: eliminate the intermediate mixed-case marker spelling everywhere — installer grammar accepts only `NAAB GATE` (other spellings refused fail-closed as near-match candidates), docs/records scrubbed, release asset rebuilt — merged via PR #17 (`f1ac92f`).
- [x] `fix/deep-audit-review`: deep audit fixes — `NG-006` (`%27` optional-quote bug + `%3D`), `NG-018` (`.env.example.*` boundary + multi-suffix), `NG-021` (ReDoS elimination), `NG-003`/`NG-027`/`NG-103` (leading `union` boundary + `+` after `<script`), `NG-007`/`NG-008`/`NG-013`/`NG-016`/`NG-023` narrow encoding/variant completeness, `rules/nginx/hardening.conf` (`~` backup parity); `build.py`/`install.py`/`package_release.py`/`check_links.py` hardening; harness cleanup/strict reload/hardening header assertions; EN/FA doc parity (Hangul typo in `docs/fa/hardening.md`, wrong-language link in `docs/fa/installation.md`, stale perf/Nginx/WP/ADR/AGENTS.md updates) — merged via PR #18 (`1fbcca1`), CI `50669304279` + CodeQL `50669303811` green (37/37 unit, 286/286 Apache, 267/267 Nginx).
- [x] `fix/final-round-audit`: final-round adversarial audit — `NG-009`/`NG-027` encoded `=` (`%3d`) and `%20` whitespace in event-handler attributes, atomic `_write()` in `scripts/install.py` (mode-preserving, `0644` for new files, symlink-safe), ASCII English digits in all Persian docs, aligned current-facing test-count references — merged via PR #19 (`ea80694`), CI `50678909399` + CodeQL `50678908864` green (38/38 unit, 288/288 Apache, 269/269 Nginx); `v1.0.0` tag and Release rebuilt at `ea80694` and download-verified.
- [x] `fix/ng027-case-and-final-hardening`: critical Apache/Nginx parity fix — added missing `[NC]` flag to `NG-027` `rule_pattern` `RewriteRule` (fixed uppercase/mixed-case bypass on Apache); synced `%09/%0a/%0b/%0c/%0d` in `NG-027`; `NG-013` leading `.env` boundary (fixed `my.env` / `foo.env.local` false positives); `NG-002` `%255c`; `NG-004`/`005`/`011` encoded whitespace; `NG-010` `%24_`; `NG-022` `wp-config.php~`; `install.py` `.htaccess.*.tmp` prefix — merged via PR #20 (`9057be7`), `v1.0.0` re-tagged at `9057be7`, CI `50745004015` + CodeQL `50744725320` green (39/39 unit, 309/309 Apache, 290/290 Nginx).
- [x] `CHANGELOG.md` alignment PR #21 (`1b2bdea`): empty `[Unreleased]`, `[1.0.0]`, `[0.1.0-rc.2]`.
- [x] `feature/v1.1-comprehensive-improvements` (local, **not pushed**): execution modes (`blocking`/`monitor`/`disabled`), structured JSON security logging configs, user-managed Nginx exclusions (`config/nginx/exclusions.json`, `scripts/nginx_exclusions.py`), automated safe Nginx installer (`scripts/install_nginx.py`), independent malicious/benign corpora (60+60), deterministic fuzzing, regex safety checks, rule quality evaluator (`scripts/evaluate_rules.py`), metadata validator (`scripts/validate_metadata.py`), `MANIFEST.json` packaging provenance, `compare_benchmarks.py`, `soak_test.py`, CI/release/soak workflows, and EN/FA docs + ADR.

## Blocked milestones

- LiteSpeed/OpenLiteSpeed verification — blocked on an available test environment (needs owner-provided instance or explicit go-ahead to provision one in an ephemeral account). Apache 2.4 + Nginx are the tested/supported platforms; LiteSpeed remains unverified and out of scope.
- Production-like FP soak — blocked on authorized, privacy-safe traffic source. Synthetic/staging evidence only until then.

## Next highest-priority task

1. When authorized to push: open PR from `feature/v1.1-comprehensive-improvements` into `main` so Linux CI executes `run_nginx_tests.py` (new modes/exclusions/installer/logging checks), Linux Apache & Nginx benchmarks, and CodeQL.
2. Evaluate safe short-circuit optimization for Apache `disabled_mode` (avoiding `[L]` so downstream WordPress rewrites still run) after measuring Linux CI benchmark deltas.
3. Review the 2 documented FN gaps (`MAL-012` SQL comment obfuscation, `MAL-059` pipe command injection without file path) for narrow, low-FP candidate rules in a future milestone.
4. Production-like FP soak, LiteSpeed/OpenLiteSpeed test environment, and remaining deep WordPress browser flows (see PROJECT-ROADMAP.md).

## Carried forward after 1.0.0 (not 1.0.0 gates)

1. Production-like FP validation documented (duration/volume/rule IDs) — outstanding;
   needs an authorized, privacy-safe traffic source.
2. Deep browser-driven flows (block composition, settings-save, backup/scan completion)
   — outstanding; basic editor save + plugin/theme ZIP flows already evidenced.
3. LiteSpeed verification by suite — outstanding, blocked on an environment;
   explicitly excluded from the 1.0 support scope instead.
4. Installer in-place upgrade path (design + regression tests) — post-1.0 candidate.
5. Full local + Linux CI green on the exact stable commit; package + checksums
   re-verified from published assets — done for 1.0.0; repeat for every release.
