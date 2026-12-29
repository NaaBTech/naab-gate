# NaaB Gate — Project Roadmap

Last updated: 2026-12-28. Canonical status snapshot lives in
`DEVELOPMENT-STATUS.md` (same folder). Release history lives in `CHANGELOG.md`.

## Released

### 1.1.2 (2026-12-28) — finalized locally, pending commit/tag/publish
- Deep-review fixes on the unpublished 1.1.1 tree: encoded-boundary bypass
  closure, wider SQL/XSS/shell/sensitive-file coverage, NG-001 multiline-form
  FP fix, self-contained 75-member release archive with real Nginx smoke
  verification, split oversized Nginx maps, installer/exclusions/tooling
  hardening, EN/FA doc corrections (see CHANGELOG [1.1.2]).
- 30 core rules + 3 optional bot rules. 1.1.0 and 1.1.1 were never tagged or
  published; latest *published* release remains 1.0.0 until this tree is
  committed, tagged `v1.1.2`, and released.

### 1.1.1 (2026-12-23) — finalized locally, superseded by 1.1.2 (never published)
- Everything in the unpublished 1.1.0 tree (execution modes, JSON logging, Nginx
  exclusions + safe installer, corpora/fuzz/evaluator, NG-030, `$uri`/`$server_name`
  Nginx hardening) plus the final-round adversarial audit fixes: encoded-spelling
  expansion (both letter cases, punctuation, exact classes), comment/tautology/
  handler/shell-command coverage, FP boundary fixes, Apache in-situ upgrade,
  Nginx mode/exclusion preservation, package stale-vs-source verification, and
  SHA-pinned CI actions (see CHANGELOG).
- 30 core rules + 3 optional bot rules. 1.1.0 was never tagged or published;
  superseded by 1.1.2 before publication.

### 1.0.0 (2026-12-20) — latest published stable
- Tag `v1.0.0` → `9057be7` (merge of PR #20; rebuilt/re-tagged from original
  `3dac636` through `ea80694` after deep-audit fixes); stable GitHub Release. The repository was made public on
  2026-12-20 after the final-audit round (owner-authorized).
- Apache 2.4 `.htaccess` + Nginx map/server editions generated from the same registry;
  29 core rules + 3 optional bot rules; guided interactive installer and one-page
  simple guides (EN/FA).
- Verified on the rebuilt `v1.0.0` commit (`9057be7`): build consistency, 39/39 unit,
  309/309 Apache integration, 290/290 Nginx integration, Linux CI + CodeQL green;
  WordPress 7.2 / WooCommerce 11.4.1 staging documented (56 recorded flows, zero confirmed
  false positives). *(Original `3dac636` tag: 27/27 unit, 258/258 Apache, 238/238 Nginx.)*
- Carried-forward limitations stay explicit: production-like soak outstanding;
  LiteSpeed/OpenLiteSpeed **unverified and excluded from support scope**; deep
  browser composition / settings-save / backup-completion flows not driven.

### 0.1.0-rc.2 (2026-12-18) — superseded by 1.0.0
- Tag `v0.1.0-rc.2` → `836cf59` (GitHub Pre-release with Apache archive + SHA256SUMS).
- 29 core rules + 3 optional bot rules; Apache 2.4 `.htaccess` edition (at that time).
- Verified: build consistency, 27/27 unit, 258/258 Apache integration (Windows + Linux CI),
  WordPress 7.2 / WooCommerce 11.4.1 staging flows (56 recorded, zero confirmed false positives).

## Post-1.0.0 priorities (in priority order)

1. **Production-like false-positive validation.** Longer staging runs with rule-attribution
   logging (`NAAB_GATE_RULE`); synthetic-but-real WP/WC traffic at volume. No production
   traffic/credentials without owner authorization and privacy-safe handling. Evidence
   target: documented duration, volume, allowed/blocked counts, rule IDs, adjustments.
2. **Remaining browser-driven WordPress flows.** Deep block-content composition,
   WP Super Cache settings-save transaction, UpdraftPlus backup completion, Wordfence
   scan completion. Record exact versions; claim only what ran.
3. **LiteSpeed/OpenLiteSpeed verification (needs environment).** Procure a disposable
   instance, run the existing integration suite via an adapter, probe normalization
   variables per server. Until then: unverified and outside the supported scope
   (Apache 2.4 + Nginx are the tested/supported platforms).
4. **Installer upgrade path.** In-place update of an installed block (inspect version,
   validate markers, detect local edits inside the block, backup, explicit plan,
   rollback) per AGENTS.md §8. Regression-tested before any release claim.
5. **Performance completeness.** Repeat benchmark with hardening and bots modules
   enabled; record Linux numbers from CI artifacts alongside the Windows snapshot.
6. **Documentation completion.** Full-fidelity Persian translations for long-form pages
   (advanced tier, research summaries) as polish; keep counts/versions mechanically
   consistent (link checker + build check in CI).

## Future editions (research-gated, not commitments)

- **NaaB Gate Advanced** — server-config edition (SetEnvIfExpr + authz deny, detection-only
  logging). Requires its own implementation + test suite; reference sketch in
  `docs/en/advanced.md` is illustrative only.
- **NaaB Gate Nginx** — delivered in 1.0.0: generated map/server edition from the same
  registry with its own real-Nginx suite and normalization analysis; future work is
  parity maintenance, never a mechanical Apache port.
- **NaaB Gate WordPress** — optional PHP companion (body inspection, filters) and/or
  learning/allowlist mode informed by Deny All's troubleshooting workflow; generic core
  stays allowlist-free.
- **NaaB Gate Intelligence** — curated, versioned signature updates; only with a
  maintenance/verification process and signed/versioned distribution.

## Non-goals

- No POST-body/upload inspection claims from the `.htaccess` edition.
- No ModSecurity/CRS compatibility claims without an implemented, tested engine.
- No LiteSpeed/Nginx support claims without per-platform suites.
- No feature-count-driven development: every rule ships with rationale + corpus evidence.
