# Development Status

_Last updated: 2026-12-20 (final-audit + public-release session). Verify hashes/runs live before acting._

| Field | Value |
|---|---|
| Current version | `1.0.0` (stable, published: tag `v1.0.0` + GitHub Release; repository made **public** 2026-12-20 after the final-audit round, owner-authorized) |
| Release tag | `v1.0.0` → annotated tag object `b6310452…`, target commit `ea80694407b82b94605043b9e5b5f389a3086267` (rebuilt 2026-12-20; rc.2 tag `v0.1.0-rc.2` → `836cf59…` preserved) |
| GitHub Release | https://github.com/NaaBTech/naab-gate/releases/tag/v1.0.0 (stable Release; assets: `naab-gate-1.0.0-apache.zip`, `SHA256SUMS` — rebuilt at `ea80694`, download-verified; sha256 recorded in `SHA256SUMS`) |
| Main commit (at release) | `ea80694407b82b94605043b9e5b5f389a3086267` (merge of PR #19 — **the current `v1.0.0` tag target**) |
| Current main HEAD | `ea80694407b82b94605043b9e5b5f389a3086267` (merge of PR #19) |
| Active development branch | `fix/ng027-case-and-final-hardening` (based on `main` @ `ea80694`) |
| Default branch | `main` (repository made **public** 2026-12-20, owner-authorized; description/topics/homepage configured) |
| Latest verified CI runs | main push CI `50678909399` success @ `ea80694`; main CodeQL `50678908864` success @ `ea80694`; PR #19 CI `50678763722` success @ `e9d9ee7` |

## Verification baseline (exact values)

- Build consistency: PASS (`python scripts/build.py --check`, 32 rules)
- Unit tests: 39/39 PASS (27 at original 1.0.0 + 3 final-audit + 2 brand-spelling + 7 deep-audit/parity regression tests)
- Apache integration: 309/309 PASS — Apache 2.4.54 (Win64, local); 288/288 at `v1.0.0` @ `ea80694`
- Nginx integration: 269/269 PASS on `v1.0.0` @ `ea80694` (Linux CI; PR CI updates count for this branch)
- WordPress staging: WP 7.2 / PHP 8.3.36 — 56 recorded flows, 0 confirmed false positives
- WooCommerce: 11.4.1 — shop/cart/checkout (COD test gateway)/registration/REST/webhook/admin all PASS in staging
- Release asset: downloaded post-publish, checksum MATCH, extracted installer install/status/remove byte-exact PASS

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
- [x] `fix/ng027-case-and-final-hardening`: critical Apache/Nginx parity fix — added missing `[NC]` flag to `NG-027` `rule_pattern` `RewriteRule` (fixed uppercase/mixed-case bypass on Apache); synced `%09/%0a/%0b/%0c/%0d` in `NG-027`; `NG-013` leading `.env` boundary (fixed `my.env` / `foo.env.local` false positives); `NG-002` `%255c`; `NG-004`/`005`/`011` encoded whitespace; `NG-010` `%24_`; `NG-022` `wp-config.php~`; `install.py` `.htaccess.*.tmp` prefix. Verified locally: 39/39 unit, 309/309 Apache 2.4.54, 84/84 links, reproducible zip verify PASS.

## Blocked milestones

- LiteSpeed/OpenLiteSpeed verification — blocked on an available test environment (needs owner-provided instance or explicit go-ahead to provision one in an ephemeral account). Apache 2.4 + Nginx are the tested/supported platforms; LiteSpeed remains unverified and out of scope.
- Production-like FP soak — blocked on authorized, privacy-safe traffic source. Synthetic/staging evidence only until then.

## Next highest-priority task

After 1.0.0 publishes: deep block-content browser composition, WP Super Cache settings-save
transaction, UpdraftPlus backup completion, and Wordfence scan completion (see PROJECT-ROADMAP.md). 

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
