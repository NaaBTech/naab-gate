# Changelog

All notable changes to NaaB Gate are documented here.
Versioning is by rule-ID stability: released IDs keep their meaning; pattern changes that
alter corpus intent get new IDs (see docs/en/updating-and-removal.md).

## [Unreleased]

- **Critical Apache/Nginx parity & final hardening:**
  - `NG-027` (`scripts/build.py`): added missing `[NC]` flag to `rule_pattern` `RewriteRule`
    (`[NC,F,E=NAAB_GATE_RULE:NG-027]`). Previously uppercase/mixed-case path payloads
    (`/item/1%20UNION%20SELECT%201`, `/page/<SCRIPT>alert(1)</SCRIPT>`, `/page/<svg%20ONLOAD=1>`)
    bypassed `NG-027` on Apache while being blocked by Nginx (`~*`).
  - `NG-027`: synced `%09/%0a/%0b/%0c/%0d` whitespace separators with `NG-003`.
  - `NG-013`: added leading boundary `(?:^|[=&/]|%2f|%5c|\x5c)` before `.env` so legitimate
    query values like `/?f=my.env` or `/?f=foo.env.local` do not false-positive.
  - `NG-002`: added `%255c` double-encoded backslash traversal (matching `NG-016`).
  - `NG-004`, `NG-005`, `NG-011`: matched encoded whitespace (`%20/%09/%0a/%0b/%0c/%0d/+`)
    before `(`/`%28` and in `waitfor delay` / `into outfile|dumpfile`.
  - `NG-010`: matched percent-encoded `$` (`%24_`) for PHP superglobal probes.
  - `NG-022`: matched tilde editor backups for `wp-config.php~`.
  - `scripts/install.py`: atomic temp-file prefix now starts with `.ht` (`.htaccess.*.tmp`
    instead of `..htaccess.*.tmp`) so an interrupted write stays covered by Apache's default
    `<FilesMatch "^\.ht">` deny.
  - `docs/roadmap/DEVELOPMENT-STATUS.md`, `docs/roadmap/PROJECT-ROADMAP.md`: synced rebuilt
    `v1.0.0` tag commit and current suite counts.

- **Deep audit fixes (rules, tooling, tests, docs):**
  - `NG-006`: fixed `%27` optional-quote regex bug (`%27?` → `(?:%27)?`) and added
    encoded equality (`%3d`) so `%27`/`%3D` boolean tautologies are blocked without
    changing corpus intent.
  - `NG-018`: anchored negative lookahead boundary for `.env.example`/`.sample`/`.template`
    and allowed multiple dotted suffixes so `.env.example.secret` and `.env.production.local`
    are blocked (matching the hardening module intent).
  - `NG-021`: eliminated quadratic ReDoS backtracking on long single-segment URLs containing
    repeated `backup`/`dump`/`database` keywords (strictly linear scan in Python `re` and PCRE).
  - `NG-007`, `NG-008`, `NG-016`: narrow encoding/separator completeness (`+` after `<script`,
    `%09/%0a/%0d` in `javascript:`, `%255c` double-encoded backslash traversal).
  - `NG-009`, `NG-027`: match encoded equality (`%3d`) and `%20` whitespace in HTML event-handler
    attribute assignments (`on[a-z]+(?:\s|%20)*(?:=|%3d)`).
  - `scripts/install.py`: atomic file writes via temp file + `fsync` + `os.replace` (preserving
    existing file mode, `0644` for new files, symlink-safe).
  - Aligned current-facing test-count references (`README.md`, EN/FA Nginx and compatibility docs,
    ADRs, `DEVELOPMENT-STATUS.md`).
  - `NG-003`, `NG-027`, `NG-103`: added leading separator boundary before `union` so words like
    `reunion select` do not false-positive; synced `+` after `<script` in `NG-027` and `NG-103`.
  - `NG-013`, `NG-023`, `rules/nginx/hardening.conf`: match `.env.*` (excluding templates) in
    query strings, match `phpinfo.php[0-9]?`/`phtml` variants, and deny `~` editor backups in
    Nginx hardening for Apache parity.
  - `scripts/build.py`: removed unused `shutil` import, fixed typo, rejected tabs and trailing
    backslashes in patterns (Apache token / Nginx quoted-map hazards).
  - `scripts/install.py`: read core block source once per install, validate assembled block
    before backup/write (fail closed), and match conflict markers case-insensitively.
  - `scripts/package_release.py`: write `SHA256SUMS` with LF endings for cross-OS verification
    and pass explicit UTF-8 decoding in `verify()`.
  - `scripts/check_links.py`: ignore fenced code blocks when extracting markdown links.
  - Integration/benchmark harnesses: clean up temporary workdirs, filter disabled core rules,
    fail loudly on `nginx -s reload` failure, guard `--concurrency >= 1`, fix percentile index
    boundary, and expand hardening header assertions.
  - Documentation parity: fixed Hangul typo in `docs/fa/hardening.md`, wrong-language link in
    `docs/fa/installation.md`, stale performance snapshot in `README.md`/`docs/fa/performance.md`,
    stale Nginx/WP status in `AGENTS.md`, `docs/fa/compatibility.md`, `docs/fa/wordpress.md`,
    `docs/fa/README.md`, `docs/fa/troubleshooting.md`, ADR, parity report, and `DEVELOPMENT-STATUS.md`.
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
  BEGIN/END grammar), and the installer refuses blocks written with any other
  marker spelling fail-closed. Environment-variable names (`NAAB_GATE_*`) are
  unchanged technical identifiers. No rule patterns changed.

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
