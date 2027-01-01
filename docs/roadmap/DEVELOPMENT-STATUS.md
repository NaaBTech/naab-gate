# Development Status

_Last updated: 2026-12-28 (1.1.2 finalized locally: deep-review fixes on the unpublished 1.1.1 tree, rebuilt dist + release package; not yet committed/tagged/published). Verify hashes/runs live before acting. GitHub-side claims below (PR #22 merge, CI/CodeQL run IDs, branch deletion, repo settings) are recorded from the tree and were NOT independently verified in the 2026-12-28 local review; there is no CodeQL workflow file in-tree, so claimed CodeQL runs would be GitHub default setup._

| Field | Value |
|---|---|
| Current tree version | `1.1.2` (finalized 2026-12-28 locally; pending commit, tag `v1.1.2`, and GitHub Release; `1.1.0` and `1.1.1` were never tagged/published) |
| Current published version | `1.0.0` (stable, published: tag `v1.0.0` + GitHub Release; repository is **public**) |
| Release tag | `v1.0.0` → annotated tag object `f45d6d49729f473dbd0d94893e8097bd79820939`, target commit `9057be72fada9f0fc866b1e4b9779ce3f0903377` (rc.2 tag `v0.1.0-rc.2` → `836cf59…` preserved) |
| GitHub Release | https://github.com/NaaBTech/naab-gate/releases/tag/v1.0.0 (stable Release; assets: `naab-gate-1.0.0-apache.zip`, `SHA256SUMS` — 90062 bytes, SHA-256 `16935fda801618e494c39634d41c877d3b9a6ab95e8987d54687af2c8a513c9b`, download-verified) |
| Main commit (current) | `ee60ab6` (merge of PR #23 — `1.1.1` audit fixes, NG-030, encoded expansion, installer/CI hardening; PR #22 merged earlier at `78ab09c`) |
| Active development branch | `fix/v1.1.2-deep-review` (branched from `origin/main` @ `ee60ab6` for `1.1.2` deep-review + 2026-12-29 audit fixes) |
| Default branch | `main` (public, PVR, secret scanning, push protection, Dependabot alerts & security updates, branch protection enabled) |
| Latest verified CI runs (on `main`) | PR #23 `cc7d220`: CI `51746141533` success, CodeQL `51746138353` success (100/100 unit, 530/530 Apache 2.4.66, 512/512 Nginx 1.28.3); PR #22 merge `78ab09c`: CI `51263484682` success, CodeQL `51263483545` success, `release-validate` `51263518599` success, `soak-scheduled` `51263525046` success; published `v1.0.0` @ `9057be7`: CI `50745004015` success, CodeQL `50744725320` success |

## 2027-01-01 local update — limited cookie module + experimental LiteSpeed

- Added optional, off-by-default cookie payload module NG-104..106 (script/event-handler, SQLi, traversal/wrapper); core remains 30 rules and cookie values are never logged in full.
- Separate cookie corpora: TP=12 TN=12 FP=0 FN=0; core evaluation unchanged TP=80 TN=80 FP=0 FN=0.
- Local verification on Muse computer: build check 36 rules, unit 132 OK (1 skipped), regex safety pass, links 100/0, Apache integration 653/653, Nginx integration 634/634, package build-and-verify pass.
- LiteSpeed/OpenLiteSpeed remain experimental/unverified, staging trial only; no support claim and no real LiteSpeed instance test yet.
- No version bump (still 1.1.2 with Unreleased entry), no commit/tag/push/deploy, no production soak.

## Verification baseline — 1.1.2 finalized locally 2026-12-28 (exact values)

- Build consistency: PASS (`python scripts/build.py --check`, 33 rules: 30 core, 3 bots, 0 Nginx exclusions)
- Nginx exclusions check: PASS (`python scripts/nginx_exclusions.py --check`)
- Unit tests: **122 total, OK (1 skipped)** (`python -m unittest discover -s tests/unit`; incl. PCRE2-compile check via `grep -P` and `test_review_2026_12_28.py`)
- Regex safety: PASS (`check_regex_safety.py --budget-ms 50`; 33 rules x 31 adversarial inputs; worst NG-009 ~31-45 ms across runs on the shared VM)
- Fuzz testing: PASS (`fuzz_rules.py --seed 42 --iterations 1000`, 157 hits, worst ~38 ms; `--seed 7 --iterations 2000`, 302 hits, worst ~41 ms; budget 50 ms)
- Independent rule evaluation: PASS (`evaluate_rules.py --fail-on-fp`; **`TP=80 TN=80 FP=0 FN=0 precision=1.0 recall=1.0 fpr=0.0`** on the unchanged 80+80 corpora)
- Documentation links: PASS (`python scripts/check_links.py`; 98 relative links, 0 broken)
- Metadata consistency: PASS (`python scripts/validate_metadata.py --tag v1.1.2`; `registry_version=1.1.2`)
- Release package: PASS (`python scripts/package_release.py --build-and-verify`, then `--verify`; 75 members, exact member set + per-file hashes + extraction smoke incl. real Nginx install/remove, exclusions `--check`, `build.py --check`; archive size/SHA-256 in `dist-release/MANIFEST.json` + `SHA256SUMS`; corrupted-copy spot check correctly fails)
- Apache integration: **623/623 PASS** — Apache 2.4.58 (Ubuntu, local VM; modes, exclusions, logging redaction, bots, hardening, installer round-trips, BOM refusal, subdir, per-rule registry examples isolated)
- Nginx integration: **605/605 PASS** — Nginx 1.24.0 (Ubuntu, local VM; modes, exclusions incl. `$server_name` host scoping, logging, bots, hardening, `install_nginx.py` round-trip, split-map rules, per-rule registry examples isolated)
- Soaks (blocking, conc 4, 10 s each, expanded corpora): Apache 3976 req, 0 errors, 3585 benign (0 blocked), 391 malicious (391 blocked), 0 5xx; Nginx 43649 req, 0 errors, 39339 benign (0 blocked), 4310 malicious (4310 blocked), 0 5xx (shared-VM numbers, not performance claims)
- Determinism: PASS (dist rebuilt byte-identical; release zip rebuilt in a second directory with identical SHA-256)
- Generated sizes: Apache core `.htaccess` 54857 bytes, Nginx core maps 77431 bytes (1.1.1: 35606 / 25721; growth is the widened coverage + encoded-boundary expansion + split maps). Performance figures in docs predate this growth and need re-measurement.
- Provenance note: the 1.1.1 package found on disk on 2026-12-28 had been rebuilt on Windows (Python 3.13.1, `source_commit: "unknown (dirty tree)"`, 188241 bytes) vs the 2026-12-23 Linux build (188072 bytes); the 1.1.2 package supersedes both. CI uses Python 3.12.
- Windows Apache note: the recorded Win64 530/530 run (1.1.1 tree) used core-answered backslash/`%5c` expectations (Win32 `THE_REQUEST` normalization differs); exact Windows Apache/Nginx versions and dates for that run are not recorded in-tree, and the 1.1.2 patterns/splitter have not been verified on Windows.
- **Not yet done:** commit, tag `v1.1.2`, GitHub Release publish, remote CI/CodeQL on the 1.1.2 tree, production-like long-duration FP soak, LiteSpeed/OpenLiteSpeed verification (still unverified), performance re-measurement, Windows verification.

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
- [x] Final-round adversarial audit (1.1.1) — merged via PR #23 (`ee60ab6`), CI `51746141533` + CodeQL `51746138353` green (100/100 unit, 530/530 Apache 2.4.66, 512/512 Nginx 1.28.3).

## Blocked milestones

- LiteSpeed/OpenLiteSpeed verification — blocked on an available test environment (needs owner-provided instance or explicit go-ahead to provision one in an ephemeral account). Apache 2.4 + Nginx are the tested/supported platforms; LiteSpeed remains unverified and out of scope.
- Production-like FP soak — blocked on authorized, privacy-safe traffic source. Synthetic/staging evidence only until then.

## Next highest-priority task

1. Commit and push the `1.1.2` audit changes (via PR into `main` to respect branch protection) so Linux CI verifies all 122 unit tests (incl. PCRE2 `grep -P`, symlink, and POSIX permission tests), Apache, Nginx, benchmarks, and CodeQL.
2. When authorized: tag and publish `v1.1.2` after CI is green on the exact merge commit (and verify downloaded release assets).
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
