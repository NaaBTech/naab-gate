# Development Status

_Last updated: 2026-12-20 (1.0.0 stable release session). Verify hashes/runs live before acting._

| Field | Value |
|---|---|
| Current version | `1.0.0` (stable; prepared on `release/1.0.0`, tag target = forthcoming merge commit on `main`) |
| Release tag | `v0.1.0-rc.2` → annotated tag object `751aa24…`, target commit `836cf599d0ee9d3634dc930139009f0e51574770` |
| GitHub Release | https://github.com/NaaBTech/naab-gate/releases/tag/v0.1.0-rc.2 (Pre-release, private repo; assets: `naab-gate-0.1.0-rc.2-apache.zip` sha256 `6d180180c08808e6b5fe0e11037a81ddc285d34eafbb2cda98ef7e5407b3a0cb`, `SHA256SUMS`) |
| Main commit (at release) | `836cf599d0ee9d3634dc930139009f0e51574770` (merge of PR #1; parents `e12777f` + `a42dce6`) — **the tagged rc.2 commit** |
| Current main HEAD | `c4364f54fbbafba237840e5bc547d0eba66a7d67` (merge of PR #11) — superseded on this release branch by the 1.0.0 version-alignment commits |
| Active development branch | `release/1.0.0` (based on `main` @ `c4364f5`) |
| Default branch | `main` (repository remains **PRIVATE**) |
| Latest verified CI runs | main push `50659971864` success @ `c4364f5`; main push `50319378256` success @ `6727e6f`; PR #11 run `50659849634` success @ `d5e0c7f` |

## Verification baseline (exact values)

- Build consistency: PASS (`python scripts/build.py --check`, 32 rules)
- Unit tests: 27/27 PASS
- Apache integration: 258/258 PASS — Apache 2.4.72 (Win64, local) and Apache 2.4.68 (Linux CI)
- Nginx integration: 238/238 PASS — Nginx 1.31.11 (Windows, local) and Linux CI job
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
- [ ] `release/1.0.0`: stable version alignment (registry/dist/docs), full verification, tag + GitHub Release — this branch, pending PR CI + merge + tag/release.

## Blocked milestones

- LiteSpeed/OpenLiteSpeed verification — blocked on an available test environment (needs owner-provided instance or explicit go-ahead to provision one in an ephemeral account). Apache-only support stands meanwhile.
- Production-like FP soak — blocked on authorized, privacy-safe traffic source. Synthetic/staging evidence only until then.

## Next highest-priority task

After 1.0.0 publishes: deep block-content browser composition, WP Super Cache settings-save
transaction, UpdraftPlus backup completion, and Wordfence scan completion (see PROJECT-ROADMAP.md). 

## Outstanding release gates for 1.0.0

1. Production-like FP validation documented (duration/volume/rule IDs).
2. Browser-driven Gutenberg + plugin/theme ZIP install/update evidence.
3. Representative SEO/cache/security/form/backup plugin staging results (exact versions).
4. LiteSpeed verified by suite **or** explicitly excluded from 1.0 scope.
5. Installer in-place upgrade path (design + regression tests) — only if scoped for 1.0.
6. Full local + Linux CI green on the exact stable commit; package + checksums re-verified from published assets.
