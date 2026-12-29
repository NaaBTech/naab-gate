# NaaB Gate — Competitive & Technical Research

> **Historical snapshot — superseded in part.** NaaB Gate figures below predate
> the current tree (30 core rules, Apache + Nginx editions, execution modes).
> See `docs/roadmap/DEVELOPMENT-STATUS.md` and `CHANGELOG.md` [1.1.2].

| Item | Detail |
|---|---|
| Date of research | 2026-12-18 |
| Product | NaaB Gate – Lightweight Web Request Firewall (NaaB Tech) |
| Method | Primary sources only: supplied archive files, live upstream pages, repository source files, WordPress.org SVN trunk/API. Every claim below is labelled **Verified** (seen in source), **Maintainer claim** (upstream documentation), or **Conclusion** (our analysis). |
| Access limitations | `perishablepress.com` blocks some automated fetchers; pages were retrieved directly and are quoted from the retrieved text. The WordPress plugin directory pages were read via the official API/SVN. Web search was unavailable in the research environment; all sources were reached by their canonical URLs. |

Projects reviewed: the maintainer's personal Gist, 8G Firewall (archive v1.5 + upstream), 7G, 6G,
nG-SetEnvIf, BBQ Firewall (WordPress), Deny All Firewall (WordPress), htpw, OWASP ModSecurity +
Core Rule Set, SamWaf.

---

## 1. The maintainer's personal Gist (whoismh11, "htaccess-security.md")

**Verified.** Single revision (created 2025-04-08), one file, ~126 lines, retrieved in full from
`gist.githubusercontent.com`. Contents: `Options -Indexes`; `.htaccess` protection in 2.2 syntax
(`order allow,deny`); an "LFI patch" block; an "XSS patch" block ending in
`RewriteRule ^(.*)$ index_error.php [F,L]`; a large "SQL patch" block; an "Anti Shell" block;
`RemoveHandler/AddType` for `.pl/.py/.cgi`; an "Anti Scanner" block (user-agent list + redirect
to `http://127.0.0.1/`); a CVE-2011-3192 Range-header `SetEnvIfRange` snippet; an obsolete
`X-Content-Security-Policy` header; and a pointer to the nG Firewall.

**Verified defects** (why it cannot be transferred wholesale):

- The LFI, SQL and Anti-Shell blocks contain `RewriteCond`s but **no `RewriteRule` in the same
  `<IfModule>` block — they are inert**. Conditions without a following rule do nothing.
- The SQL block contains a syntax error (`elt\(}encode\(` — a stray `}`), UTF-8 curly quotes
  inside a character class, and a pattern
  `(order).*(by).*(\%[0-9A-Z]{0,2})` that matches "order … by …" plus any two characters
  (massive false-positive surface).
- The Anti-Scanner block matches user-agents with substring `SF`, redirects scanners to
  `http://127.0.0.1/` (a redirect loopback, not a block), and reads a custom header
  (`%{HTTP:Acunetix-Product}`) many stacks will not have.
- The 2.2 `order/deny` syntax requires `mod_access_compat` on Apache 2.4; without it the file
  returns HTTP 500. The Range snippet requires `mod_setenvif` + `mod_headers` — server-level
  assumptions in a file meant to be copy-pasted.
- `X-Content-Security-Policy: allow 'self';` is a dead draft header with invalid CSP syntax.
- `RemoveHandler`/`AddType` need `AllowOverride FileInfo` and break legitimate CGI.

**Conclusions for NaaB Gate.** The Gist is best read as personal hardening notes, not a WAF.
Salvageable *concepts* (TRACE/TRACK blocking, `php://filter`, superglobal probes,
scanner friction) were re-implemented independently as NG-026/NG-012/NG-010/NG-101 with
corrected, tested patterns. Everything else was rejected for the reasons above; the defects
directly motivated three NaaB Gate design rules: (1) every rule must be exercised by an Apache
integration test, (2) directives are separated by the `AllowOverride` they need, (3) no
directive ships without a stated configuration context.

---

## 2. 8G Firewall (Perishable Press)

**Verified** from the supplied `8G-Firewall-v1.5.zip` (both files extracted and read in full)
and the upstream page (updated 2026-11-07; download still **v1.5**, 2025-09-27, ~17 KB text):

- Architecture: six `mod_rewrite` sections (Query String, Request URI, User-Agent, Remote Host,
  HTTP Referrer, HTTP Cookie, Request Method). Each section is an OR-chain of `RewriteCond`s
  followed by one `RewriteRule .* - [F]`. Logging lines are present but commented out and point
  to a separate PHP logger (`/nG_log.php`).
- The header puts `ServerSignature Off`, `Options -Indexes` and `RewriteBase /` **outside** any
  `<IfModule>` guard — on a host without `AllowOverride Options` this is an HTTP 500, and
  `RewriteBase /` is wrong for subdirectory installs. (NaaB Gate separates these.)
- Query-string rules mix generic signatures (**verified examples**: character classes like
  `` `|<|>|\^|\|\\|0x00|%00|%0d%0a``) with hundreds of tool-specific literals
  (`fckfinder`, `sux0r`, `grablogin`, shell names, …). Single-character classes in a query
  string are a standing false-positive risk for APIs that legitimately carry `|`, `` ` ``
  or `^` in values.
- Request-URI rules are dominated by filename fingerprints (shell kits, random junk tokens such
  as `blowfish`, `xertive`) plus extension blocklists that include `.ya?ml` — which blocks
  legitimate public API specifications such as `openapi.yaml` (NaaB Gate deliberately excludes
  YAML/TOML; rule NG-022 covers ini/inc/cfg/conf/wp-config instead).
- User-Agent rules block `curl`, `go-http-client`, and a long list of crawlers including
  `ahrefs`, `commoncrawl`, `claudebot` (**verified** in v1.5 text).
- Remote-Host rules match hosting-company substrings (`amazonaws`, `justhost`, …). **Conclusion:**
  `%{REMOTE_HOST}` requires `HostnameLookups` (off by default), so on most hosts this section
  silently never matches; enabling lookups adds a DNS lookup per request. NaaB Gate ships no
  remote-host rules.
- Cookie rule in v1.5 is `( < | > | \' | %0A | %0D | %27 | %00 )` — note v1.5 *removed* `%3C/%3E`
  (changelog), a documented false-positive lesson we adopted by scoping NG-025 to NUL/CRLF only.
- Method rule blocks `connect|debug|move|trace|track` — `MOVE` is a WebDAV method some
  legitimate clients use (NaaB Gate NG-026 blocks TRACK only — CONNECT is core-rejected
  before rewrite on tested Apache builds and is not claimed as rule enforcement — and
  documents that TRACE cannot be intercepted in `.htaccess` at all).
- Changelog evolution (v1.0 2023-02-09 → v1.5 2025-09-27) is a false-positive diary:
  removals of `login`, `install`, `home`, `blog`, `tmp`, `phpmyadmin`, `administrator`,
  `export.php`, `loader`, `nbot` (added in v1.4, removed in v1.5), `ghost`, `c99`, `char`;
  tightening rewrites (`demon` → `(\b)demon(\b)`, `load_file` → `(\b)load_file`); and an
  app-specific carve-out in v1.5: `(?<!SAML)request`. Upstream comments likewise document
  recurring breaks in `wp-admin` plugin pages (the `_admin(er)` URI fingerprint) and a Media
  Library exact-phrase search break caused by `%22` in a query rule.
- **Maintainer claims:** "zero false positives" as a goal, complementing ModSecurity, works on
  any site, Git/SVN friendly. The changelog/comments show this is an aspiration managed by
  continuous removal, not a measured property.
- **License (verified):** custom free license — use permitted provided the two credit lines
  remain. It is not an SPDX licence. **Decision:** NaaB Gate patterns are independently
  written; no 8G text, pattern strings beyond unavoidable generic attack vocabulary
  (e.g. the literal words `information_schema`, `union … select`), or documentation were copied.

## 3. 7G and 6G Firewall (Perishable Press)

**Verified** from upstream pages (7G updated 2026-11-08, download v1.6; 6G page updated
2026-09-26). Same family/architecture as 8G at smaller size (7G ~12 KB). 7G introduced
turn-key PHP logging for blocked requests; both generations are sold on cumulative tuning
across a decade of releases ("beta" fine-tuning periods to burn down false positives).

**Conclusions:** the generational lesson is *subtractive* — each generation is largely the
previous one minus patterns that broke real sites, plus a few additions. NaaB Gate starts from
that lesson (small, tested rule set; per-rule exclusions) rather than importing any generation's
list. 6G's troubleshooting-driven development and 7G's logging-via-PHP also informed our
diagnostics design (server-level logging is the advanced path; see ADR).

## 4. nG-SetEnvIf (github.com/t18d/nG-SetEnvIf)

**Verified** from repository source (`develop` branch): a downstream fork of 8G v1.5
(file dated 20251006) re-implemented for Apache with `mod_setenvif`
(`SetEnvIfExpr`/`SetEnvIfNoCase … bot`) plus a final
`<RequireAll> Require all granted / Require not env bot` — i.e. detection sets an environment
variable and authorization denies. Nginx variant: `map` blocks in `http` context
(`8g-firewall.conf`) returning a numeric reason, evaluated in `server` context (`8g.conf`),
with `$ng_reason` available to `log_format`. License **GPL-3.0** (verified LICENSE file).
Install requires server configuration (`Include` inside `<Directory>` / nginx `include`), not
`.htaccess` — on Apache the author explicitly recommends `httpd.conf` over `.htaccess`.

**Conclusions:** the SetEnvIf design is architecturally superior for server-managed installs
(no rewrite loop, single authorization decision, structured logging) and validates our
"Advanced" roadmap tier. It cannot serve shared-hosting `.htaccess` users, and its rule content
is GPL-3.0 — we treat it as a design reference only, with no code or pattern reuse. An Apache
"Advanced" edition based on the same *pattern of design* (env-flag + `Require not env`) is a
documented future option, not part of the 1.x core.

## 5. BBQ Firewall — Block Bad Queries (WordPress plugin)

**Verified** from WordPress.org SVN trunk (`block-bad-queries.php`, stable tag 20261106;
plugin API: 100,000+ active installs — maintainer/distribution claim). **GPLv2 or later.**

- PHP-level filtering on `plugins_loaded`: `preg_match` of imploded pattern arrays against
  `REQUEST_URI`, `QUERY_STRING`, `HTTP_USER_AGENT`, `HTTP_REFERER`. All four arrays are
  filterable (`request_uri_items`, `query_string_items`, …) — genuinely good exclusion design.
- Long-request guard: URI or referrer over 2000 chars (filterable) blocks.
- POST scanning exists but is **off by default** (`bbq_post_scanning` default false) and only
  inspects `$_POST` *values* against a small XSS-oriented list.
- Response: `403` headers + `Connection: close`, optional `error_log` of the matched text
  (off by default), `bbq_response` action for extensibility.
- Runs only under WordPress/PHP — protects nothing on non-WP stacks, and costs a PHP bootstrap
  per request, but gains body access, structured filters, and per-site tuning.

**Conclusions:** BBQ proves the app-level segment (exclusions API, logging hook, body scan) —
capabilities `.htaccess` cannot offer. NaaB Gate adopts the *idea* of a filter API in
`.htaccess`-feasible form (per-rule E-flag exclusions) and lists a PHP companion as roadmap.

## 6. Deny All Firewall (WordPress plugin)

**Verified** from WordPress.org SVN trunk/readme (v2.0.6, GPLv2+): a **deny-by-default**
allowlist generator. It inventories the site's published content/files, generates `.htaccess`
rules allowing exactly that (plus REST/cron/`admin-ajax.php`), refuses everything else at the
server, refreshes automatically when content changes (switching to broader matching when rule
count would bloat `.htaccess`), records blocked requests in a capped (~10 MB) troubleshooting
log with one-click allowlisting, handles Cloudflare IPs only from verified proxy ranges,
physically materializes `robots.txt`, and removes its artifacts on deactivation.

**Conclusions:** the strongest false-positive *management* design in this set (learn → generate
→ troubleshoot → allowlist → regenerate), but correctness depends entirely on the inventory
being complete — a new plugin endpoint or form is blocked until regeneration. That coupling is
acceptable for a WordPress edition, wrong for a generic firewall. Recorded as the leading
design candidate for a future "NaaB Gate WordPress" learning mode; explicitly not the generic
core's default.

## 7. htpw — Htaccess to Protect WordPress (github.com/drego85/htpw)

**Verified** from source (`htaccess`, v1.5, 2026-01-21, **GPL-3.0**): WordPress-scoped
hardening — `<Files>` denies for `wp-config.php`/logs/readmes in *both* authz generations
(2.2 compat fallback), `Options -Indexes`, rewrite blocks for `wp-admin/install.php`,
`wp-includes/*.php` direct hits, VCS/debug files, PHP execution under uploads, ^-anchored
scanner user-agent blocks (better FP hygiene than substrings), `xmlrpc.php` IP allowlist for
Jetpack/Akismet ranges, and a modern header set (HSTS gated on HTTPS via `expr=`, CSP present
but commented out).

**Conclusions:** three transferable lessons, all adopted independently: dual-generation authz
guards; HSTS only over HTTPS; CSP shipped commented because a wrong CSP breaks sites. Its
active `xmlrpc.php` IP list is exactly the staleness risk we documented by shipping that block
commented in our WordPress profile. GPL-3.0 content was not reused.

## 8. OWASP ModSecurity + Core Rule Set (CRS)

**Verified** from project pages/README: LibModSecurity v3 (Apache-2.0) is a platform-independent
engine with connectors (Apache v2 module still maintained separately, nginx, IIS); CRS
(Apache-2.0) is the rule corpus: SecRules with stable IDs, anomaly scoring instead of
any-match blocking, paranoia levels, per-rule exclusions/PL tuning, JSON audit logs, and a
large regression-test operation in CI.

**Conclusions:** NaaB Gate deliberately borrows the *engineering* (stable IDs, severity +
confidence metadata, rationale per rule, exclusion mechanism, corpus-driven tests, detection
that is inspectable) without borrowing the engine, the rule text, or compatibility claims.
`.htaccess` mod_rewrite has no scoring, no phases, and no body access; pretending otherwise
would be dishonest — see `docs/en/limitations.md`.

## 9. SamWaf (github.com/samwafgo/SamWaf)

**Verified at README level** (depth limited; architecture taken from its published design
diagram/README): Apache-2.0, Go, runs as a **reverse proxy** in front of the origin with a web
management UI, embedded encrypted SQLite (MySQL/PostgreSQL optional), Docker images, IP/URL
allow/block lists, CC-attack controls, local-only processing.

**Conclusions:** a different deployment class (proxy you must operate) solving the same problem
for self-hosters who want a console. It validates demand for an "Intelligence/console" tier but
is out of scope for a shared-hosting `.htaccess` product; nothing was reused.

---

## 10. Comparison matrix

| Project | Architecture | Server / runtime | Inspection | Detection | Blocking | Logging | Config / exclusions | Licence |
|---|---|---|---|---|---|---|---|---|
| Personal Gist | `.htaccess` snippets | Apache, mod_rewrite (+assumed headers/setenvif) | QS, URI, UA | signatures | 403 / redirect | none | edit file | author's Gist (no licence stated) |
| 8G v1.5 | mod_rewrite sections | Apache `.htaccess` or server config | QS, URI, UA, remote host, referrer, cookie, method | signature lists | 403 | optional PHP logger (separate tutorial) | delete/comment sections | custom attribution licence |
| 7G / 6G | mod_rewrite sections | Apache `.htaccess` | QS, URI, UA, referrer, … | signature lists, tuned-down | 403 | built-in PHP logging (7G+) | delete/comment lines | custom attribution licence |
| nG-SetEnvIf | SetEnvIfExpr + `Require not env` (Apache); `map` (nginx) | Apache server config / nginx http+server | same targets as 8G | signature lists (8G content) | 403 via authz / `return` | nginx `$ng_reason`; Apache log config | edit include files | GPL-3.0 |
| BBQ Firewall | PHP `preg_match` on `plugins_loaded` | WordPress/PHP ≥5.6.20 | URI, QS, UA, referrer; POST values (opt-in) | signature arrays | 403 + close | optional `error_log` + action hook | WP filters API — best in class | GPLv2+ |
| Deny All Firewall | generated `.htaccess` allowlist | WordPress/PHP ≥7.0, Apache | full URI space (allowlist) | inventory allowlist | server deny before PHP | capped troubleshooting log + dashboard | UI allowlist/redirects, auto-regeneration | GPLv2+ |
| htpw | `.htaccess` hardening | Apache, WP only | specific paths, UA | hardening + scanner UA | 403 / Files deny | none | edit file | GPL-3.0 |
| ModSecurity + CRS | native module/connector engine | Apache/nginx/IIS, C/C++ | args, headers, body, files, phases | signatures + anomaly scoring, paranoia levels | phase actions, disruptive/non-disruptive | JSON audit log | SecRules, exclusions, PL tuning | Apache-2.0 |
| SamWaf | reverse proxy (Go) | Linux/Windows/ARM, Docker | proxied HTTP incl. body | lists + CC heuristics | proxy 403 | DB + UI attack logs | web UI | Apache-2.0 |
| **NaaB Gate (this product)** | **mod_rewrite per-rule blocks + E-flag attribution** | **Apache 2.4 `.htaccess` + Nginx map/server** | **QS, URI, raw request line, cookie, method (+UA/referrer in optional module)** | **small tested signature set, severity/confidence metadata** | **403 with rule-ID env var** | **access-log rule ID via advanced vhost config; honest `.htaccess`-only limits** | **per-rule/path-scoped E-flag exclusions, global off-switch** | **AGPL-3.0** |

Performance evidence: upstream projects publish no reproducible benchmarks (**verified absence**
in the pages/sources reviewed — claims are qualitative). NaaB Gate therefore measures itself
(`tests/performance/`, numbers in `docs/en/performance.md`) and declines to publish comparative
performance claims it cannot reproduce.

## 11. Cross-cutting conclusions that shaped NaaB Gate

1. **False positives are the product risk, not detection breadth.** Every mature project above
   evolves by *removing* rules. NaaB Gate ships 30 core rules (29 at the measured snapshot), each with positive/negative
   corpus entries executed against real Apache, and documents known FP scenarios per rule.
2. **Configuration context is part of correctness.** `Options`, `Header`, `SetEnv`,
   `ServerSignature` each need specific `AllowOverride`/scope; mixing them into one paste-in
   file (8G header, the Gist) manufactures HTTP 500s. Hence four separate artifacts:
   core / hardening / bots-optional / WordPress profile.
3. **Exclusions must work at the layer that blocks.** SetEnv-based exclusion silently fails
   under per-dir rewrite (fixup timing, verified on Apache 2.4.72); E-flag capture inside
   mod_rewrite is the mechanism that actually works. BBQ's filter API and Deny All's
   allowlist UI prove the demand; ours is the `.htaccess`-native equivalent.
4. **User-Agent/Referrer/Remote-Host are weak signals.** 8G blocks `curl` and AI crawlers by
   default; Deny All shows the allowlist alternative; nG-SetEnvIf shows logging the reason.
   NaaB Gate: optional module, scanner signatures only, never `curl`, never search crawlers,
   no remote-host rules (dead without `HostnameLookups`).
5. **Apache normalization decides what `.htaccess` can see.** Verified on 2.4.72: encoded
   traversal is core-normalized/404 before rewrite; TRACE is core-answered before rewrite;
   REQUEST_URI is decoded in the per-dir path. Rules were placed against `THE_REQUEST` where
   the raw spelling survives, and TRACE moved to server-level guidance. Any future rule must
   be validated the same way — against a real server, not a regex tester.
6. **Licences differ and matter.** Custom attribution (nG), GPL-3.0 (nG-SetEnvIf, htpw),
   GPLv2+ (BBQ, Deny All), Apache-2.0 (CRS, SamWaf). NaaB Gate is independently implemented
   under AGPL-3.0 (NaaB Tech convention); concepts and attack vocabulary are generic, no
   upstream pattern text, rulesets, or code were incorporated. See `NOTICE`.
