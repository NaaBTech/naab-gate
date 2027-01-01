# Changelog

All notable changes to NaaB Gate are documented here.
Versioning is by rule-ID stability: released IDs keep their meaning; pattern changes that
alter corpus intent get new IDs (see docs/en/updating-and-removal.md).

## [Unreleased]

### Added

- Optional limited cookie-payload module NG-104…106 (script/event-handler,
  SQLi and traversal/stream-wrapper shapes in the Cookie header), off by
  default for Apache (`cookie.htaccess.optional`) and Nginx
  (`--with-cookie`). Core behavior is unchanged. Separate cookie corpora
  evaluate TP=12 TN=12 FP=0 FN=0; this is finite-corpus evidence, not a
  production guarantee. LiteSpeed/OpenLiteSpeed are now explicitly labeled
  **experimental / unverified** (staging trial only; no live LiteSpeed test
  and no support claim). No version bump yet; repackage before publish.

- Syslog forwarding and Fail2ban repeat-offender examples in
  `docs/en/logging.md` / `docs/fa/logging.md`, built on the existing
  JSON security log (blocked decisions only; monitor-mode
  `would_block` lines never match the documented filter, which is
  regression-tested in `tests/unit/test_logging_docs.py`). Docs and
  tests only — no rule, installer or default behavior change, so no
  version bump; the release archive should be repackaged before the
  next publish so the packaged docs match.

## [1.1.2] — 2026-12-28

Deep-review fixes on top of the unpublished 1.1.1 tree (1.1.0 and 1.1.1 were
never tagged or published; latest published release remains 1.0.0). Shipped
matching behavior and the archive member set change, hence the version bump
instead of reusing 1.1.1, whose finalized artifacts already exist.

### Changed

- **Org consistency (2026-12-28):** README brand header (light/dark logo
  SVGs under `assets/brand/`, also packaged in the release archive, which
  grows from 73 to 75 members) and "Part of NaaB Tech" footer; added
  `.editorconfig`; `.gitattributes` now marks binary assets/archives;
  `.gitignore` no longer ignores the tracked `dist-release/` and
  `eval-reports/` artifacts or every `*.zip` (only `*manual-apply*.zip`).
  `scripts/validate_metadata.py` enforces these so they cannot drift back.

### Security fixes

- **Encoded-boundary bypass closed (`scripts/build.py`):** negated
  word-boundary classes now expand to decoded-boundary form, so encoded
  punctuation before a keyword (`%28union select`, `%27union`, `%28eval(`)
  matches, while encoded letters after a keyword (`select%61`, `$_GET%61`)
  no longer false-positive. Class parsing handles leading `]`, escaped range
  endpoints, and `^`/`]` members; registry validation rejects backreferences
  and `${...}`/`$<digit>`/`%{...}` interpolation hazards; duplicate JSON keys
  are rejected in registry/manifest/corpus/config loaders.
- **SQL coverage:** `INTERSECT`/`EXCEPT SELECT`, stacked `;DROP/INSERT/...`,
  parenthesized subqueries, `WAITFOR TIME`, `EXTRACTVALUE`/`UPDATEXML`, and
  tautology forms (`OR 1--`, `admin'--`, `OR TRUE`, double-quoted operands,
  `IS TRUE`, `NOT FALSE`, `EXISTS(SELECT`, `BETWEEN`, many-paren) in
  NG-003/004/005/006, with the benign `admin's guide and 'tips'` shape kept
  clean. Quoted operands over 64 chars and generic function comparisons
  remain bounded limitations.
- **XSS/scheme coverage:** quote-aware NG-009/NG-027 handler window (raw
  `;`/`>` inside a quoted attribute no longer bypasses; 192-char bound kept),
  NG-008/NG-012 tab/LF/CR and entity-letter/colon scheme spellings, leading
  C0 controls, and a raster `data:image/...;base64` exemption so legitimate
  image data URIs in GET pass NG-012/NG-030.
- **Code injection / wrappers:** NG-010 `$HTTP_*_VARS` and bare superglobal
  names, NG-011 `file_get_contents`/`readfile`/`highlight_file`/
  `show_source`/`call_user_func_array`/`parse_str`, NG-012 `file://`,
  `rar://`, `ogg://`, `compress.zlib://`, `ssh2://` wrappers.
- **Sensitive files:** credential/dot-directory names (`.aws`, `.ssh`,
  `.docker`, `.idea`, `.vscode`, `.kube`, `.gnupg`, `.npmrc`, `.netrc`,
  `.DS_Store`), `web.config`, key material (`id_rsa*`, `*.key|pem|p12|pfx`),
  generic config/log extensions, editor `~` backups, wider backup-archive
  suffixes, `.htaccess.txt`-style copies, query-string mirrors (NG-013), and
  Windows/NTFS terminators (trailing dots/spaces, `::$DATA`) in
  NG-018–NG-023. Hardening companions mirror the new names.
- **Path signatures (NG-027):** tautology, time-based SQL, `javascript:`/
  `data:text/html`, superglobals, code-exec functions, stream wrappers,
  `information_schema`, and `;`/`|` shell commands in the path now match;
  `;jsessionid=` and ordinary slugs stay clean.
- **Shell injection (NG-030):** versioned interpreters (`python3`, `php8.2`),
  wrappers (`sudo`, `timeout 5`, `FOO=bar`, `xargs`, `busybox`, redirections),
  `${IFS}`/`$IFS$9` separators, generalized `/bin` paths, `ash`/`ksh`/`pwsh`/
  `ncat`/`socat`, Windows `dir`/`net`/`type`/`systeminfo`/`ipconfig`/
  `certutil`, and everyday commands (`tac`, `more`, `sort`, `cp`, `mv`,
  `touch`). Pipe/semicolon lists containing a command word (`fields=name|id`)
  remain a documented false-positive class; quote-split command names
  (`wh''oami`) remain a bounded limitation.
- **2026-12-29 audit fixes:** narrowed NG-030's raster `data:image/*;base64,`
  exemption so `image/png;whoami` / `image/png|id` / `image/png%26id` /
  `image/png;base64+/etc/passwd` can no longer bypass NG-030; tightened
  NG-003 stacked-query verb/object pairing (`DROP`/`ALTER`/`TRUNCATE` +
  object, `INSERT INTO`, `DELETE FROM`) so `; update from yesterday` no
  longer false-positives; aligned NG-013 `id_rsa.pub` negative handling
  with NG-022; lowered `NGINX_MAP_PATTERN_LIMIT` to 3360 so wrapped map lines
  stay <= 3400 chars; removed duplicate negative examples in NG-021/NG-027;
  made new Windows symlink unit tests skip gracefully without symlink
  privilege; aligned `docs/en/release-process.md` with tracked `dist-release/`.
- **NG-103:** reverse CRLF (`%0a%0d`) and `INTERSECT`/`EXCEPT` added.

### Fixed

- **NG-001 false positive:** ordinary multiline form values
  (`message=Hello%0d%0aWorld`, textarea/address CRLF, which browsers produce
  normally) no longer block; NUL and CRLF header-injection shapes
  (CRLF + header-like token or second CRLF) still block.
- **Release archive self-containment:** the zip now ships
  `rules/registry/rules.json`, `scripts/build.py`, and the companion rule
  sources (66 -> 73 members), so the documented Nginx install and exclusions
  workflow runs from the extracted archive. Package verification now
  smoke-tests a real Nginx install/remove round-trip, the exclusions
  compiler, and `build.py --check` from the extracted tree (status-only smoke
  previously masked the broken archive), rejects symlink/non-regular zip
  members, shape-checks manifest provenance, and builds via `mkstemp`.
- **Nginx maps:** patterns over the Nginx config-parameter limit are split
  into sub-maps plus a combiner map (NG-006, NG-013, NG-030); no generated
  maps line exceeds 3400 chars.
- **Installers:** Nginx installer refuses symlinked/non-regular install-dir
  destinations, keeps backups out of `sites-enabled` reached through a
  differently-named symlink, validates the resolved `--install-dir`, parses
  Allman-style braces, and `remove` gained the lost-update guard. Apache
  installer refuses a target created between read and write (no silent
  overwrite without backup), warns that in-block manual edits are replaced
  wholesale and when hardlinks would diverge, and cleans partial backups.
- **Exclusions compiler:** registry-version semver validation, `--output`
  aliasing the config/registry refused, `mkstemp` atomic write with mode
  preservation, and caps on hosts/path/reason/rendered line length.
- **Tooling honesty:** evaluator rejects empty corpora and cross-corpus
  duplicate IDs; soak verdict fails on monitor/disabled 403s, 5xx, untested
  traffic classes, and non-http(s) targets; bench records status counts and
  warmup errors; benchmark comparison rejects NaN/empty snapshots and checks
  p95; link checker ignores fenced headings as anchors and catches
  repository-escaping links; metadata validator derives documented CLI flags
  from the scripts and rejects apply-flags on read-only subcommands.
- **Docs:** corrected the modes ADR `$host` -> `$server_name`, in-place
  Apache upgrade guidance (EN/FA), read-only Nginx subcommand flags,
  stale pre-merge/performance sentences, roadmap 1.0.0 endpoint, historical
  banner pointers, competitive-analysis/parity counts, and explicit
  cookie/referer/user-agent payload scope and bounded-window limitations.

### Known limitations (unchanged unless noted)

- Cookie, referer, and user-agent **payloads** are not inspected in core
  (cookie CRLF/NUL only; optional bots module covers UA/referer signatures).
  Whether to add core cookie-payload inspection is an owner decision.
- Bounded windows remain: NG-009/NG-027 192-char handler window, SQL comment
  bounds, NG-006 64-char quoted operands. Attribute-context XSS without `<`,
  quote-split shell command names, and double-decoding applications remain
  outside signature coverage.
- LiteSpeed/OpenLiteSpeed unverified; long production-like FP soak
  outstanding; performance figures predate the larger 1.1.1/1.1.2 ruleset
  and need re-measurement.

## [1.1.1] — 2026-12-23

Final-round adversarial audit fixes on top of the unpublished 1.1.0 tree
(1.1.0 was never tagged or published; latest published release remains
1.0.0). Shipped matching behavior changes, hence the version bump.

### Fixed

- **Encoded-spelling expansion (`scripts/build.py`):** raw-target patterns
  now expand letters to both encoded cases (`a` -> `(?:a|%61|%41)`, closing
  `%55nion`), escaped and unescaped literal punctuation to `(?:char|%XX)`
  (closing `union%28select`, `union%2f%2a%2a%2fselect`, `globals%3d1`),
  `\d`/`\w` to their exact encoded sets, and positive character classes to
  `(?:[class]|%<exact-hex-set>)` (never any-encoded-byte). Negated classes
  and lookbehinds are left unexpanded; `\+` still denotes the query-string
  space spelling, not a literal plus.
- **SQL separators (NG-003/004/005/006/011/027/103):** inline comments are
  now `/\*[^*]{0,1000}(?:\*(?!/)[^*]{0,1000})*\*/` (asterisks allowed
  inside, 1000 non-asterisk chars between asterisks; a total-length
  `{0,1000}` group bound does not compile under PCRE2 when the separator
  repeats — verified against Apache — and the 1.1.0 entry below misstated
  the old bound as `{0,20}`, it was `[^*/]{0,200}`), bounded `--`/`#`
  line comments (200 chars) are
  separators, the separator is optional after `union*/`, and
  `union(all select` / `union all(select` match.
- **NG-006:** parenthesized tautologies (`or((1=1))`), `or 1 in(1)`,
  `!=`/`<>`/`<=>`/`<=`/`>=`/`==`, hex (`0x1`), signed/decimal operands,
  `xor`/`||`/`&&` operators, and `%XX` inside quoted operands.
- **NG-009/027:** handler assignment allows `+`/`%0c` before `=` and no
  longer crosses `&`/`;` (a handler in a later query parameter is not a
  match); 192-char window documented as the padding bound.
- **NG-002/016:** dot-pair boundary — `wait...`, `price=100..`, and
  `hello.../world` pass; `../../`, `.../`, and `....//` still block.
- **NG-012:** `data:text/plain;base64,...` and `data:,...` forms match;
  `metadata:` no longer matches NG-008/NG-012.
- **NG-030:** optional path prefix (`/bin/`, `/usr/bin/`, `./`), optional
  `(`/`{`, single encoded `&` (`%26`) separator, and an extended command
  list (env, printenv, pwd, hostname, echo, find, grep, head, tail,
  base64, ps, zsh, dash, node, ruby, awk, sed, chmod, rm, openssl, dig,
  nslookup, eval, exec). Pipe/semicolon lists containing a command word
  (`dog|cat`, `;env`) are a documented false-positive class.
- **NG-008:** tab/LF/CR between every letter of `javascript`/`vbscript`/
  `data`/`text`/`html`, entity colons (`&colon;`, `&#00058;`, `&#x003a;`),
  and a word-character prefix boundary (`metadata:text/html` passes).
- **False-positive boundaries:** NG-013 `darwin.ini`/`reboot.ini` and
  `etc/hostsfile` pass; NG-005 `information_schema2` passes; NG-021 no
  longer blocks standalone `.bz2`/`.xz`/`.zst` or keyword-prefixed product
  archives (`backup-plugin.zip`, `database-exporter.zip`,
  `dump-truck-manual.zip`) while `site-backup-2026.tar.gz` and
  `database-backup.zip` still block; NG-013/018 allow
  `.env.production.example` and `.env.example.json` (`.env.example.local`
  still blocks); NG-101 token boundaries (`HydraBrowser` passes,
  `sqlmap/1.0` blocks).
- **Path trailing hardening:** NG-018–023/028 accept `;` and backslash
  trailing forms; NG-029 matches `%5c` in the path; NG-017 matches
  overlong `%c0%bc`/`%c0%be` and `%u003c`/`%u003e`. NG-017/NG-029
  compatibility notes corrected (path-only inspection).
- **Apache installer upgrade:** `install` replaces an existing core block
  in place at its current position (plan states old -> new version; mode/
  exclusion lines above it stay above it) instead of refusing and forcing
  remove+reinstall. `status` reports non-core (bots/hardening/wordpress/
  logging) block versions; bots-only state is reported correctly and its
  enforcement line no longer triggers a spurious stranded-mode warning.
- **Nginx installer:** dry-run plan lists every install-dir create/
  overwrite; a customized `naab-gate-mode.conf` or exclusions map is
  preserved on reinstall unless `--force`; warns when more than one
  server block exists (only the first is protected); status/remove use
  same-file alias detection; an explicit `--binary` must identify as
  nginx (`-v` output), rejecting e.g. `/bin/true`.
- **Nginx exclusions:** `*.example.org` and `_` host keys accepted
  (matched literally against the first `server_name`), trailing-dot
  hostnames normalized; first-`server_name` semantics documented in
  generated headers and EN/FA docs.
- **Package verification:** `--verify` now fails when the archive is stale
  vs the source tree, requires the manifest `files` map and an object
  manifest, reports decode errors as package errors (no tracebacks), and
  flags extra files in the release directory.
- **Tooling:** regex-safety/fuzz reject `nan`/`inf` budgets and empty
  registries; evaluator compiles with `re.ASCII`; CI actions are pinned
  to full commit SHAs (Dependabot keeps them updated).
- **Corpora:** malicious/benign evaluation corpora expanded 60+60 -> 80+80
  with the bypass and false-positive cases above; evaluation remains
  `TP=80 TN=80 FP=0 FN=0` on the shipped corpora.

## [1.1.0] — 2026-12-23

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

### Security fixes (deep review, 2026-12-23)

- **Encoded-letter bypass closed:** raw-target rules (query string, request
  line, cookie, referer) are written in decoded form and now expanded at build
  time so any single percent-encoded keyword letter (`%75nion`, `<%73cript>`,
  `%65tc/passwd`) matches — PHP decodes the query string once before the app
  sees it, so these previously bypassed NG-002…NG-013 entirely.
- **Nginx sensitive-file parity:** `REQUEST_URI` rules now map to `$uri`
  (decoded/normalized path, like Apache) instead of raw `$request_uri`;
  encoded spellings (`/%2eenv`, `/.git%2fconfig`) no longer bypass, and path
  rules no longer fire on query-string values.
- **Mode/exclusion key hardening:** Nginx mode and exclusion maps are keyed on
  `$server_name` (config-controlled) instead of the attacker-controlled
  `Host` header (`$host`).
- **New rule NG-030** (shell command injection in query string) and widened
  signatures: SQL `UNION DISTINCT SELECT`, conditional comments
  (`/*!50000union*/`), line-comment separators, `get_lock`, tautology
  `like`/`in`/comparison forms, `data:text/html` + `vbscript:` + entity-colon
  schemes, additional PHP wrappers (`phar://`, `zip://`, `data://`, `glob://`),
  mixed-encoding traversal (`.%2e/`), `.envrc`, `.git-credentials`,
  `debug.log`/`error_log`, editor swap/backup suffixes. NG-017/NG-029 are now
  scoped to the request path (encoded `<>`/backslash in search queries no
  longer false-positives).
- **Installer safety:** Nginx installer same-file alias detection
  (symlink/relative paths), backups/temp files kept out of `sites-enabled/*`
  include globs, explicit `--binary` typo is a hard error, `--install-dir`
  config-injection validation, stream/mail `server {}` context refusal,
  duplicate-include detection for all shipped files/globs; Apache installer
  stranded mode/exclusion-line warning, symlink-atomic writes, `O_EXCL`
  backups, lost-update recheck, logging-marker recognition, `status` exit
  code on malformed files. Both installers reject abbreviated flags.
- **Tooling gates that actually gate:** `package_release.py --verify` now
  verifies the *existing* archive/MANIFEST/SHA256SUMS (writing nothing;
  `--build-and-verify` for fresh checkouts) with exact member set and
  per-file hashes; evaluator fails on undocumented false negatives;
  soak test fails on errors/missed attacks/dead server; bench RPS counts
  completed requests and fails on phase errors; `build.py`/`check_links.py`
  reject unknown flags; registry validation rejects empty/no-op registries,
  unknown fields, non-boolean `default_enabled`, and PCRE-hostile patterns.
- **Docs/CI:** fixed documented Nginx installer flags (`--nginx-conf`,
  `--with-*`) and mode variable name (`$naab_mode`) in EN/FA; CI jobs gained
  timeouts, concurrency cancellation, env-passed dispatch inputs, and
  `persist-credentials: false`.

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
- Independent evaluation now `TP=60 TN=60 FP=0 FN=0` on the shipped corpora:
  the former documented gap `MAL-059` (pipe command injection) is closed by the
  new NG-030 rule (shell metacharacter + command word; pipe-filter values such
  as `filter_color=red|blue` do not match). Finite-corpus numbers only — not a
  real-world detection guarantee.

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
