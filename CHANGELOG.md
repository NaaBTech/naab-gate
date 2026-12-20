# Changelog

All notable changes to NaaB Gate are documented here.
Versioning is by rule-ID stability: released IDs keep their meaning; pattern changes that
alter corpus intent get new IDs (see docs/en/updating-and-removal.md).

## [Unreleased]

- **Final-audit hardening (post-1.0.0, no rule changes):** release archive now also
  ships the simple guides and Nginx user docs (EN/FA), normalizes packaged text to LF,
  fixes the zip creator system for cross-OS byte-reproducibility, and refuses to
  archive through symlinks. The installer refuses files with mixed LF/CRLF/CR line
  endings fail-closed (they cannot round-trip byte-exactly) and reports an unreadable
  core-block source as a clean installer error. Registry validation now also checks
  the `registry_version` format embedded in generated markers. Repository hygiene:
  `.gitattributes` pins LF for text/dist artifacts; `.gitignore` covers the manual
  `.htaccess.backup` from the simple guide. Repository made public (owner-authorized)
  after this audit round; description/topics configured.
- **Brand spelling:** the display name is `NaaB Gate` throughout prose and docs;
  generated machine markers use the uppercase `NAAB GATE` spelling (matching the
  BEGIN/END grammar). The installer also recognizes the intermediate `NaaB GATE`
  spelling from a brief 1.0.0 archive build (status/remove/duplicate refusal) and
  refuses blocks whose BEGIN/END spellings differ. Environment-variable names
  (`NAAB_GATE_*`) are unchanged technical identifiers. No rule patterns changed.

## [1.0.0] — 2026-12-20

First stable release. Includes everything from `0.1.0-rc.2` below, plus the Nginx edition
and simpler onboarding described next. Verified on the exact release commit: build
consistency PASS; unit tests 27/27; Apache integration 258/258 (2.4.72 local, 2.4.68
Linux CI); Nginx integration 238/238; WordPress 7.2 + WooCommerce 11.4.1 staging
validation documented. Known limitations remain as documented in
`docs/en/limitations.md` (no POST-body inspection; LiteSpeed/OpenLiteSpeed unverified;
production-like soak outstanding; deep browser composition/settings-save/backup
completion not driven) — see the rc.2 section below for the full evidence record.

- **Simpler onboarding:** interactive installer mode (`python scripts/install.py` with no
  arguments — guided prompts, plan-first, explicit confirmation), one-page simple guides
  in English/Persian (`docs/en/simple-guide.md`, `docs/fa/simple-guide.md`), and a
  "simplest path" box in the README. No rules or behavior changed.
- **Nginx edition** (generated from the same registry): `dist/nginx/naab-gate-maps.conf` +
  `naab-gate-server.conf` (http/server includes), optional bots maps/server files, and an
  optional hardening snippet. Verified against real Nginx 1.31.11 locally (238 checks:
  fixtures, registry negatives, per-rule isolated positives, bots, hardening) with a new
  Linux CI job. See `docs/en/nginx.md` and `docs/architecture/nginx-edition.md`.
  No rule patterns changed.

## [0.1.0-rc.1] — 2026-12-18

First release candidate. Verified state at release:

- Comparative research completed from primary sources (personal Gist reviewed in full;
  supplied 8G v1.5 archive analyzed line-by-line; 7G/6G, nG-SetEnvIf, BBQ, Deny All, htpw,
  ModSecurity/CRS, SamWaf) — `docs/research/competitive-analysis.md`.
- Architecture decision recorded (Apache 2.4 `.htaccess` core; server-config Advanced tier
  and Nginx/PHP editions deferred with reasons) — `docs/architecture/architecture-decision-record.md`.
- 29 core rules (NG-001…NG-029) + 3 optional bots rules (NG-101…NG-103), implemented
  independently from a canonical registry with per-rule metadata and positive/negative
  corpus entries. Generated dist files are build-checked in CI.
- **Real-Apache integration suite: 99/99 checks pass** on Apache 2.4.72 (Win64):
  attack shapes blocked, legitimate shapes (incl. WordPress-like admin/REST/AJAX/login,
  Unicode, generic APIs) allowed, per-rule and scoped exclusions verified, global
  off-switch verified, optional modules and subdirectory installs verified, POST-body
  non-inspection verified as a documented limitation. Live WordPress soak not yet run.
- Unit tests: 9/9 (registry validation, import hygiene, installer round-trip + CRLF safety).
- Performance measured (Apache 2.4.72, loopback static site): ≈ +0.5 ms per legitimate
  request sequential mean; see docs/en/performance.md for methodology and caveats.
- Key empirical findings baked into the design (all verified on 2.4.72, documented in
  limitations.md): `SetEnv` exclusions cannot work for per-dir rewrite (E-flag capture
  used instead); TRACE is core-answered before `.htaccess`; single-encoded traversal is
  core-normalized away (rules target literal/double-encoded/overlong spellings via
  `THE_REQUEST`); bare `\\` patterns are mangled by config tokenization (`\x5c` used).
- Safe installer (`scripts/install.py`): dry-run by default, timestamped backups,
  duplicate-install refusal, conflict-marker warnings, CRLF preservation.
- English documentation complete for the supported scope; Persian documentation covers
  overview/installation/configuration/limitations/troubleshooting (rule-reference,
  performance, logging and advanced pages are English-only in this RC).

### Remaining work before 1.0.0 (explicitly not claimed as done)

- Live WordPress + WooCommerce + common plugin soak test on Apache (shapes tested;
  full stack not yet exercised).
- LiteSpeed / OpenLiteSpeed compatibility verification (currently **not** claimed).
- Linux Apache CI results reviewed (workflow added; Windows-local results are the
  published snapshot in performance.md until CI numbers are recorded).
- Longer false-positive soak on a production-like site with advanced logging enabled.
- Persian translations for the remaining English pages.
- Optional Nginx edition and Apache server-config ("Advanced") edition — separate
  implementations with their own test suites (roadmap, not 1.0.0 blockers unless the
  product scope is changed).

## [0.1.0-rc.2] — 2026-12-18

Remediation of three independent audits of 0.1.0-rc.1 (2026-12-18), plus WordPress/
WooCommerce staging validation and documentation alignment carried out on the
`qa/0.1.0-rc.2-compatibility` branch. Linux GitHub Actions run `50260768990` at verified
head `fc8b529` completed with all three jobs successful (Linux Apache integration:
258 passed, 0 failed; unit tests: 17 passed; build validation: successful). Local
verification is Apache 2.4.72 (Win64) plus Debian 2.4.68 results reported by the auditors.
This candidate was subsequently tagged `v0.1.0-rc.2` and published as a GitHub
Pre-release with owner authorization (superseded by the stable 1.0.0 above).

- Installer: exact marker state machine (orphan/duplicate/nested/mismatched/unknown
  `NAAB GATE` markers refused; optional-module markers never parsed as core terminators);
  UTF-8 BOM files refused fail-closed (Apache itself 500s on them) with no modification
  and no backup; regression tests for all malformed-marker shapes, BOM, and optional-block
  preservation on core removal.
- Linux harness: test-local `TypesConfig` (Debian `AH01597` startup failure fixed);
  startup errors now include the Apache error-log tail.
- NG-017: target changed `REQUEST_URI` → `THE_REQUEST` (Apache normalization decodes
  `%3E` before conds run; `%3E`-only paths escaped the old rule). Separate `%3C`-only
  and `%3E`-only positives retained.
- NG-026: TRACK-only (CONNECT removed from the rule; core 400-before-rewrite documented
  instead of claimed). Documentation drift corrected in all languages.
- Hardening: HSTS host-only by default (`includeSubDomains` demoted to a commented,
  prominently-warned opt-in); static unit assertion on the active generated directive.
- Tests: allow-cases now fail on 5xx; explicit `expect_status` for core-answered
  CONNECT (400) / TRACE (200/405); every registry positive/negative example now runs
  against real Apache/PCRE; missing companion sources fail the build closed.
  Counts: integration 258/258, unit 17/17 (local Apache 2.4.72 run).
- Follow-up audit (FUP-01…03, TQ-01/02): duplicate blocks of *any* managed kind
  (bots/hardening/WordPress, not just core) refused; BEGIN markers parsed by exact
  anchored grammars (trailing garbage refused); install/remove round-trip restores
  existing files byte-for-byte (LF/CRLF, with/without leading blank lines) by
  consuming only the separator the installer inserted; registry positives now run
  with only their own rule enabled so each 403 is attributable (this exposed and
  fixed one misattributed NG-028 corpus example — its QS payload is NG-013's);
  BOM-recovery leg asserts exactly HTTP 200.
- Final installer hardening: a separate candidate-detection stage now catches
  near-match markers (altered spacing/case/indentation, tabs, attached suffixes
  such as `GATEfoo`) before the exact supported grammar is applied, so malformed
  BEGIN/END pairs refuse install/remove fail-closed instead of being ignored;
  ordinary unrelated comments are not candidates.
- Docs: `FollowSymLinks`/`SymLinksIfOwnerMatch` prerequisite + `AH00670` troubleshooting;
  BOM prerequisite; AGPL "How to Apply" header corrected to NaaB Gate.
