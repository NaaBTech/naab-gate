# Changelog

All notable changes to NaaB Gate are documented here.
Versioning is by rule-ID stability: released IDs keep their meaning; pattern changes that
alter corpus intent get new IDs (see docs/en/updating-and-removal.md).

## [Unreleased]

### Added

- **Execution modes (`blocking`, `monitor`, `disabled`)** for both Apache and Nginx via
  unified single enforcement gates: `blocking` remains the default and fail-safe for
  invalid values; `monitor` detects and attributes the first matched rule as
  `would_block` without later rules (including optional `bots`) blocking the request;
  `disabled` (and legacy Apache `NAAB_GATE_DISABLE=1`) bypasses inspection without
  uninstalling.
- **Structured JSON security logging** configs (`rules/apache/logging.conf` →
  `dist/apache/naab-gate-logging.conf`, `rules/nginx/logging.conf` →
  `dist/nginx/naab-gate-logging.conf`) with timestamp, rule ID, severity, confidence,
  category, source IP, host, path-only URI (no query string), method, User-Agent, mode,
  and decision. Redacts cookies, `Authorization`, passwords/query strings, and POST bodies;
  documents trusted-proxy setup (`mod_remoteip` / `set_real_ip_from`) and Apache
  server/VHost vs `.htaccess` logging limits.
- **User-managed Nginx exclusions** (`config/nginx/exclusions.json`, schema v1) compiled
  and validated by `scripts/nginx_exclusions.py` into
  `dist/nginx/naab-gate-exclusions-maps.conf` (scoped by `rule`, `hosts`, `methods`,
  `path_prefix`, with required `reason`; survives regeneration).
- **Automated safe Nginx installer** (`scripts/install_nginx.py`): `discover`, `status`,
  `install`, `remove`, `verify`; brace/comment/quote-aware block parser, strict marker
  grammar, BOM/mixed-EOL refusal, dry-run default (`--yes` to apply), timestamped backups,
  atomic writes, `nginx -t` validation with automatic rollback on failure, and explicit
  `--reload`.
- **Independent security & benign corpora, fuzzing, regex safety, and rule evaluator:**
  `tests/corpus/malicious.json` (60 attack cases), `tests/corpus/benign.json` (60
  realistic benign cases), `tests/security/check_regex_safety.py`,
  `tests/fuzz/fuzz_rules.py` (deterministic seeded fuzzing), and
  `scripts/evaluate_rules.py` (JSON/CSV/Markdown metrics + `--fail-on-fp` CI gate).
- **Release engineering & observability tooling:** `scripts/validate_metadata.py`
  (single-source version check against `rules/registry/rules.json`, dist markers,
  changelog, rule reference, package list, ASCII digits in docs, optional `--tag`),
  `MANIFEST.json` provenance/SBOM-lite output in `scripts/package_release.py`,
  `scripts/compare_benchmarks.py`, `tests/soak/soak_test.py`,
  `.github/workflows/release-validate.yml` (`workflow_dispatch`, no auto-publish), and
  `.github/workflows/soak-scheduled.yml`.
- **Documentation (EN/FA + ADR):** `docs/{en,fa}/modes-and-logging.md`,
  `docs/{en,fa}/advanced-protection.md` (field-by-field inspection matrix + optional
  non-bundled ModSecurity/OWASP CRS guidance), `docs/en/compatibility.md` (Linux distros,
  hosting panels, reverse proxies/CDNs, unverified LiteSpeed/OpenLiteSpeed),
  `docs/en/release-process.md`, and `docs/architecture/modes-logging-exclusions.md`.

### Changed

- `scripts/build.py`: validates rule `category` tokens and `config/nginx/exclusions.json`,
  generates unified enforcement gates for Apache and Nginx, uses safe Apache `[S=N]`
  short-circuiting for `disabled` mode (preserving downstream WordPress/app rewrites,
  unlike `[L]`) and early rule matches (removing 62 redundant per-request `RewriteCond`
  checks), honors `REDIRECT_NAAB_GATE_*` across Apache internal redirects (so scoped
  exclusions, `monitor`, and `disabled` survive WordPress/Laravel `index.php` rewrites),
  and copies logging templates into `dist/`.
- `scripts/nginx_exclusions.py`: fixed segment-boundary regex for `path_prefix` without
  trailing `/` (`(?:/.*|$)` instead of `(?:/|$)`) so `/search` matches `/search`,
  `/search/`, and `/search/results` without matching `/search-admin`.
- `scripts/install_nginx.py`: atomic symlink-target writes (preserving symlinks),
  comment-ignoring duplicate `include` detection, and strict `log_path` validation
  against config-injection characters.
- `rules/registry/rules.json` (`NG-003`, `NG-027`): allow bounded inline SQL comment
  separators (`/\*[^*/]{0,20}\*/`), closing `MAL-012` (`1/**/UNION/**/SELECT/**/1`)
  with zero false positives and no ReDoS risk.
- `scripts/evaluate_rules.py` & `tests/soak/soak_test.py`: explicit boolean
  `expected_detect` validation, matched `rule_ids` in evaluation reports, and per-case
  `missed_attack_breakdown` / `unexpected_fp_counts` in soak reports.
- `tests/performance/bench.py`: adds `--engine apache|nginx`, `disabled_mode`,
  `naab_gate_core_monitor`, and `naab_gate_core_attacks` phases, plus POSIX CPU/RSS stats.
- `tests/integration/run_apache_tests.py` & `run_nginx_tests.py`: extended with execution
  modes, `[S=N]` downstream-rewrite preservation, JSON logging redaction/escaping, Nginx
  scoped subpath/sibling/host exclusions, and `install_nginx.py` round-trip checks.
- `.github/workflows/ci.yml`: adds `nginx_exclusions.py --check`, regex safety, seeded
  fuzzing, rule quality evaluation (`--fail-on-fp`), metadata validation, and Nginx
  benchmarking alongside Apache.
- Updated `README.md`, `docs/fa/README.md`, and EN/FA `nginx`, `configuration`,
  `logging`, `limitations`, `performance`, and `compatibility` docs to match.

### Known limitations (unchanged)

- No POST-body, upload, JSON, or XML body inspection in core (`.htaccess` / Nginx map).
- Apache structured JSON log collection requires server/VirtualHost `CustomLog` access;
  on `Action`/CGI internal redirects, Apache renames env vars to `REDIRECT_NAAB_GATE_*`
  on the final request while `env=NAAB_GATE_RULE` still evaluates the initial request
  (`env=REDIRECT_NAAB_GATE_RULE` does not fire). Use the commented opt-in
  `naabgate_json_cgi` format in `dist/apache/naab-gate-logging.conf` and coalesce
  `redirect_*` fields in your log shipper.
- LiteSpeed Enterprise and OpenLiteSpeed remain **unverified**.
- Production-like long-duration false-positive soak remains outstanding.
- Independent evaluation (`TP=59 TN=60 FP=0 FN=1`, `recall=0.9833`, `precision=1.0`,
  `fpr=0.0`) retains 1 documented signature gap: `MAL-059` (pipe command injection
  without file path — generic `|cmd` matching risks false positives on legitimate API
  filters such as `fields=name|id`).

## [1.0.0] — 2026-12-21

First stable release (originally published 2026-12-20 at `3dac636`, rebuilt and re-tagged
2026-12-21 at `9057be7` with the audit, parity, brand-spelling, and organization-alignment
fixes below). Includes everything from `0.1.0-rc.2`, plus the Nginx edition and simpler
onboarding. Verified on the exact `v1.0.0` release commit (`9057be7`): build consistency
**PASS** (32 rules); unit tests **39/39**; documentation links **87/87**; Apache 2.4
integration **309/309** (2.4.54 local, 2.4.68 Linux CI); Nginx integration **290/290**
(Linux CI); GitHub Actions CI (`50745004015`) and CodeQL (`50744725320`) green; WordPress
7.2 + WooCommerce 11.4.1 staging validation documented (56 recorded flows, zero confirmed
false positives). Release assets (`naab-gate-1.0.0-apache.zip`, `SHA256SUMS`) verified by
post-publish download, SHA-256 match, and installer round-trip.

Known limitations remain as documented in `docs/en/limitations.md` (no POST-body
inspection; LiteSpeed/OpenLiteSpeed unverified; production-like soak outstanding; deep
browser composition/settings-save/backup completion not driven).

### Added & changed

- **Simpler onboarding:** interactive installer mode (`python scripts/install.py` with no
  arguments — guided prompts, plan-first, explicit confirmation), one-page simple guides
  in English/Persian (`docs/en/simple-guide.md`, `docs/fa/simple-guide.md`), and a
  "simplest path" box in the README.
- **Nginx edition** (generated from the same registry): `dist/nginx/naab-gate-maps.conf` +
  `naab-gate-server.conf` (http/server includes), optional bots maps/server files, and an
  optional hardening snippet (`rules/nginx/hardening.conf`, incl. `~` editor backup deny
  for parity with Apache hardening). See `docs/en/nginx.md` and
  `docs/architecture/nginx-edition.md`.
- **Brand spelling finalized:** display name is `NaaB Gate` throughout prose and docs;
  generated machine markers use the uppercase `NAAB GATE` spelling (matching the
  BEGIN/END grammar), and the installer refuses blocks written with any other marker
  spelling fail-closed. Environment-variable names (`NAAB_GATE_*`) are unchanged.
- **Organization alignment (`NaaBTech/.github`):** aligned `SECURITY.md` (added
  `info@naabtech.ir` fallback route and org policy cross-links), `CONTRIBUTING.md` (linked
  org defaults, Code of Conduct, Support), `README.md` (`Community & security` section),
  and added weekly `.github/dependabot.yml` for `github-actions`. Repository made public
  (owner-authorized) with PVR, secret scanning, push protection, Dependabot security
  updates, and `main` branch protection configured.

### Security & rule fixes

- `NG-027` (`scripts/build.py`): added missing `[NC]` flag to `rule_pattern` `RewriteRule`
  (`[NC,F,E=NAAB_GATE_RULE:NG-027]`). Previously uppercase/mixed-case path payloads
  (`/item/1%20UNION%20SELECT%201`, `/page/<SCRIPT>alert(1)</SCRIPT>`,
  `/page/<svg%20ONLOAD=1>`) bypassed `NG-027` on Apache while being blocked by Nginx (`~*`).
- `NG-027`: synced `%09/%0a/%0b/%0c/%0d` whitespace separators with `NG-003`.
- `NG-006`: fixed `%27` optional-quote regex bug (`%27?` → `(?:%27)?`) and added encoded
  equality (`%3d`) so `%27`/`%3D` boolean tautologies are blocked without changing corpus
  intent.
- `NG-009`, `NG-027`: match encoded equality (`%3d`) and `%20` whitespace in HTML
  event-handler attribute assignments (`on[a-z]+(?:\s|%20)*(?:=|%3d)`).
- `NG-013`: added leading boundary `(?:^|[=&/]|%2f|%5c|\x5c)` before `.env` so legitimate
  query values like `/?f=my.env` or `/?f=foo.env.local` do not false-positive, and matched
  `.env.*` (excluding templates) in query strings.
- `NG-018`: anchored negative lookahead boundary for `.env.example`/`.sample`/`.template`
  and allowed multiple dotted suffixes so `.env.example.secret` and `.env.production.local`
  are blocked (matching the hardening module intent).
- `NG-021`: eliminated quadratic ReDoS backtracking on long single-segment URLs containing
  repeated `backup`/`dump`/`database` keywords (strictly linear scan in Python `re` and
  PCRE).
- `NG-003`, `NG-027`, `NG-103`: added leading separator boundary before `union` so words
  like `reunion select` do not false-positive; synced `+` after `<script` in `NG-027` and
  `NG-103`.
- `NG-002`, `NG-004`, `NG-005`, `NG-007`, `NG-008`, `NG-010`, `NG-011`, `NG-016`,
  `NG-022`, `NG-023`: narrow encoding, separator, and variant completeness (`%255c`,
  encoded whitespace before `(`/`%28` and in `waitfor delay` / `into outfile|dumpfile`,
  `+` after `<script`, `%09/%0a/%0d` in `javascript:`, `%24_` superglobals,
  `wp-config.php~`, `phpinfo.php[0-9]?`/`phtml`).

### Tooling, tests & documentation

- `scripts/install.py`: refuse mixed LF/CRLF/CR line endings fail-closed, report
  unreadable core-block sources cleanly, read core block once per install, validate
  assembled block before backup/write, case-insensitive conflict markers, and atomic file
  writes (`fsync` + `os.replace`, preserving file mode / `0644` for new files, symlink-safe,
  `.htaccess.*.tmp` prefix covered by Apache `^\.ht` deny).
- `scripts/build.py`: validate `registry_version` format, reject tabs and trailing
  backslashes in patterns, remove unused `shutil` import, fix comment typo.
- `scripts/package_release.py`: include simple guides, Nginx docs, and Nginx configs;
  normalize packaged text to LF; fix zip creator system for cross-OS byte-reproducibility;
  refuse symlinks; write LF-clean `SHA256SUMS`; explicit UTF-8 decoding in `verify()`.
- `scripts/check_links.py`: ignore fenced code blocks when extracting markdown links.
- Integration/benchmark harnesses: clean up temp workdirs, filter `default_enabled` core
  rules, fail loudly on `nginx -s reload` failure, guard `--concurrency >= 1`, fix
  percentile index bound, expand hardening header assertions.
- Repository & docs: `.gitattributes` LF pinning; `.gitignore` covers `.htaccess.backup`;
  ASCII English digits across all Persian docs; fixed Hangul typo in `docs/fa/hardening.md`
  and wrong-language link in `docs/fa/installation.md`; synced performance snapshot,
  Nginx/WordPress status, `AGENTS.md`, ADRs, parity report, and roadmap/status docs.

## [0.1.0-rc.2] — 2026-12-18

Remediation of three independent audits of the internal `0.1.0-rc.1` baseline
(2026-12-18), plus WordPress/WooCommerce staging validation and documentation alignment
carried out on the `qa/0.1.0-rc.2-compatibility` branch. Linux GitHub Actions run
`50260768990` at verified head `fc8b529` completed with all three jobs successful (Linux
Apache integration: 258 passed, 0 failed; unit tests: 17 passed; build validation:
successful). Local verification is Apache 2.4.72 (Win64) plus Debian 2.4.68 results
reported by the auditors. Tagged `v0.1.0-rc.2` at `836cf59` and published as a GitHub
Pre-release (superseded by stable `1.0.0` above).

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

### Baseline from 0.1.0-rc.1 (unpublished, 2026-12-18)

- Comparative research completed from primary sources (personal Gist reviewed in full;
  supplied 8G v1.5 archive analyzed line-by-line; 7G/6G, nG-SetEnvIf, BBQ, Deny All, htpw,
  ModSecurity/CRS, SamWaf) — `docs/research/competitive-analysis.md`.
- Architecture decision recorded (Apache 2.4 `.htaccess` core; server-config Advanced tier
  and Nginx/PHP editions deferred with reasons) —
  `docs/architecture/architecture-decision-record.md`.
- 29 core rules (NG-001…NG-029) + 3 optional bots rules (NG-101…NG-103), implemented
  independently from a canonical registry with per-rule metadata and positive/negative
  corpus entries. Generated dist files are build-checked in CI.
- Real-Apache integration suite: 99/99 checks pass on Apache 2.4.72 (Win64); unit tests:
  9/9.
- Key empirical findings baked into the design (all verified on 2.4.72, documented in
  `limitations.md`): `SetEnv` exclusions cannot work for per-dir rewrite (E-flag capture
  used instead); TRACE is core-answered before `.htaccess`; single-encoded traversal is
  core-normalized away (rules target literal/double-encoded/overlong spellings via
  `THE_REQUEST`); bare `\\` patterns are mangled by config tokenization (`\x5c` used).
- Safe installer (`scripts/install.py`): dry-run by default, timestamped backups,
  duplicate-install refusal, conflict-marker warnings, CRLF preservation.
