# Development Status

_Last updated: 2026-12-23 (1.1.1 finalized locally: final-round adversarial audit fixes on the unpublished 1.1.0 tree, rebuilt dist + release package; not yet committed/tagged/published). Verify hashes/runs live before acting._

| Field | Value |
|---|---|
| Current tree version | `1.1.1` (finalized 2026-12-23 locally; pending commit, tag `v1.1.1`, and GitHub Release; `1.1.0` was never tagged/published) |
| Current published version | `1.0.0` (stable, published: tag `v1.0.0` + GitHub Release; repository is **public**) |
| Release tag | `v1.0.0` → annotated tag object `f45d6d49729f473dbd0d94893e8097bd79820939`, target commit `9057be72fada9f0fc866b1e4b9779ce3f0903377` (rc.2 tag `v0.1.0-rc.2` → `836cf59…` preserved) |
| GitHub Release | https://github.com/NaaBTech/naab-gate/releases/tag/v1.0.0 (stable Release; assets: `naab-gate-1.0.0-apache.zip`, `SHA256SUMS` — 90062 bytes, SHA-256 `16935fda801618e494c39634d41c877d3b9a6ab95e8987d54687af2c8a513c9b`, download-verified) |
| Main commit (current) | `78ab09c` (merge of PR #22 — v1.1 modes, JSON logging, Nginx exclusions/installer, corpora, evaluator, CI/release workflows) |
| Active development branch | `main` (local `1.1.1` audit changes pending commit/PR/release; `feature/v1.1-comprehensive-improvements` merged and deleted) |
| Default branch | `main` (public, PVR, secret scanning, push protection, Dependabot alerts & security updates, branch protection enabled) |
| Latest verified CI runs (on `main`) | PR #22 merge `78ab09c`: CI `51263484682` success, CodeQL `51263483545` success, `release-validate` `51263518599` success, `soak-scheduled` `51263525046` success (60/60 unit, 325/325 Apache, 307/307 Nginx); published `v1.0.0` @ `9057be7`: CI `50745004015` success, CodeQL `50744725320` success |

## Verification baseline — 1.1.1 finalized locally 2026-12-23 (exact values)

- Build consistency: PASS (`python scripts/build.py --check`, 33 rules: 30 core, 3 bots, 0 Nginx exclusions)
- Nginx exclusions check: PASS (`python scripts/nginx_exclusions.py --check`)
- Unit tests: **100 total, OK (1 skipped)** (`python -m unittest discover -s tests/unit`; incl. `test_final_round.py` PCRE2-compile check via `grep -P`)
- Regex safety: PASS (`check_regex_safety.py --budget-ms 50`; 33 rules x 31 adversarial inputs, best-of-5 re-measure)
- Fuzz testing: PASS (`fuzz_rules.py --seed 42 --iterations 1000 --budget-ms 50`, 158 hits; `--seed 7 --iterations 2000`, 300 hits; no slow cases)
- Independent rule evaluation: PASS (`evaluate_rules.py --fail-on-fp`; **`TP=80 TN=80 FP=0 FN=0 precision=1.0 recall=1.0 fpr=0.0`** on the expanded 80+80 corpora)
- Documentation links: PASS (`python scripts/check_links.py`; 98 relative links, 0 broken)
- Metadata consistency: PASS (`python scripts/validate_metadata.py --tag v1.1.1`; `registry_version=1.1.1`)
- Release package: PASS (`python scripts/package_release.py --build-and-verify`, then `--verify` on the existing archive; 66 members, exact member set + per-file hashes + extraction/installer smoke; size/SHA-256 in `dist-release/MANIFEST.json` + `SHA256SUMS`)
- Apache integration: **530/530 PASS** — Apache 2.4.58 (Ubuntu, local VM; modes, exclusions, logging redaction, bots, hardening, installer round-trips, BOM refusal, subdir, per-rule registry examples isolated)
- Nginx integration: **512/512 PASS** — Nginx 1.24.0 (Ubuntu, local VM; modes, exclusions incl. `$server_name` host scoping, logging, bots, hardening, `install_nginx.py` round-trip, per-rule registry examples isolated)
- Nginx 5s soak (blocking, conc 4, expanded corpora): 11056 req, 0 errors, 9935 benign (0 blocked), 1121 malicious (1121 blocked), mean 1.804 ms, p95 2.55 ms (shared-VM contention; not a performance claim)
- Determinism: PASS (dist rebuilt twice byte-identical; release zip built twice identical SHA-256)
- Generated sizes: Apache core `.htaccess` 35606 bytes, Nginx core maps 25721 bytes (1.1.0: 23269 / 13384; growth is the encoded-spelling expansion)
- Historical (pre-1.1.0, Win64): Apache 2.4.54 integration 325/325, Apache+PHP CGI 15/15, benchmarks and 30s Apache soak as previously recorded in git history; WordPress 7.2 / WooCommerce 11.4.1 staging 56 flows, 0 confirmed FP.
- **Not yet done:** commit, tag `v1.1.1`, GitHub Release publish, remote CI/CodeQL on the 1.1.1 tree, production-like long-duration FP soak, LiteSpeed/OpenLiteSpeed verification (still unverified).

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
- [x] `feature/v1.1-comprehensive-improvements` — merged via PR #22 (`78ab09c`), branch deleted: execution modes (`blocking`/`monitor`/`disabled`), structured JSON security logging configs, user-managed Nginx exclusions (`config/nginx/exclusions.json`, `scripts/nginx_exclusions.py`), automated safe Nginx installer (`scripts/install_nginx.py`), independent malicious/benign corpora (60+60, expanded to 80+80 in 1.1.1), deterministic fuzzing, regex safety checks, rule quality evaluator (`scripts/evaluate_rules.py`), metadata validator (`scripts/validate_metadata.py`), `MANIFEST.json` packaging provenance, `compare_benchmarks.py`, `soak_test.py`, CI/release/soak workflows, and EN/FA docs + ADR. Post-merge Linux CI `51263484682`, CodeQL `51263483545`, `release-validate` `51263518599`, and `soak-scheduled` `51263525046` all green.
- [x] Final-round adversarial audit (1.1.1, local, pending commit/PR): encoded-spelling expansion rewrite, SQL comment/tautology/handler/shell coverage, FP boundaries, Apache in-situ upgrade, Nginx preservation, package stale-vs-source, SHA-pinned CI; Apache 530/530 (Linux VM), 530/530 (Win64 with core-answered `\`/`%5c` expectations), Nginx 512/512 (Linux VM).

## Blocked milestones

- LiteSpeed/OpenLiteSpeed verification — blocked on an available test environment (needs owner-provided instance or explicit go-ahead to provision one in an ephemeral account). Apache 2.4 + Nginx are the tested/supported platforms; LiteSpeed remains unverified and out of scope.
- Production-like FP soak — blocked on authorized, privacy-safe traffic source. Synthetic/staging evidence only until then.

## Next highest-priority task

1. Commit and push the `1.1.1` audit changes (via PR into `main` to respect branch protection) so Linux CI verifies all 100 unit tests (incl. PCRE2 `grep -P`, symlink, and POSIX permission tests), Apache, Nginx, benchmarks, and CodeQL.
2. When authorized: tag and publish `v1.1.1` after CI is green on the exact merge commit (and verify downloaded release assets).
3. ~~Review the 2 documented FN gaps (`MAL-012`, `MAL-059`)~~ — both closed (NG-003 comment separators, NG-030); corpora now 80+80 with FP=0/FN=0.
4. Production-like FP soak, LiteSpeed/OpenLiteSpeed test environment, and remaining deep WordPress browser flows (see PROJECT-ROADMAP.md).

## Carried forward after 1.0.0 (not 1.0.0 gates)

1. Production-like FP validation documented (duration/volume/rule IDs) — outstanding;
   needs an authorized, privacy-safe traffic source.
2. Deep browser-driven flows (block composition, settings-save, backup/scan completion)
   — outstanding; basic editor save + plugin/theme ZIP flows already evidenced.
3. LiteSpeed verification by suite — outstanding, blocked on an environment;
   explicitly excluded from the 1.0 support scope instead.
4. Installer in-place upgrade path — implemented in 1.1.1 (Apache in-situ core replacement; Nginx mode/exclusions preservation on reinstall).
5. Full local + Linux CI green on the exact stable commit; package + checksums
   re-verified from published assets — done for 1.0.0; repeat for every release.
