# ADR — Nginx Edition

> **Historical snapshot — superseded.** Numbers and architecture in this document
> predate the current tree (execution modes, Nginx exclusions/installer, NG-030).
> See `docs/roadmap/DEVELOPMENT-STATUS.md` and `CHANGELOG.md` [Unreleased] for current state.


| Field | Value |
|---|---|
| Status | Accepted (implemented 2026-12-20) |
| Context | Charter §12: future editions require research, design decision, independent test suite. The 0.1.0-rc.2 ADR deferred Nginx pending exactly this work. |
| Evidence | `tests/integration/run_nginx_tests.py` against real Nginx 1.31.11 (Windows local) and the `nginx-integration` CI job (Linux): **269 checks PASS** on current `main` (238 at `v1.0.0`) (fixtures, full-ruleset registry negatives, per-rule isolated positives, bots module, hardening snippet). |

## Decision

Generate a native Nginx edition from the same registry in `scripts/build.py`:

- **Maps file** (`dist/nginx/naab-gate-maps.conf`, http context): one `map` per rule,
  yielding the rule ID (`NG-003`…) on match, `""` otherwise.
- **Server file** (`dist/nginx/naab-gate-server.conf`, server context): one
  `if ($naab_ngXXX) { set $naab_rule NG-XXX; return 403; }` per rule, in registry order.
- Bots rules generate parallel optional files; hardening is a hand-written server-context
  snippet (`rules/nginx/hardening.conf` → copied verbatim, like the Apache companions).

## Variable mapping (the semantic decision)

| Registry target | Nginx variable | Rationale |
|---|---|---|
| `QUERY_STRING` | `$args` | Raw undecoded query string — same vantage as Apache |
| `REQUEST_URI` | `$request_uri` | Raw original target incl. query string |
| `THE_REQUEST` | `$request_uri` | Raw spelling preserved (encoded traversal, backslash, %3C/%3E) — verified by isolated positives |
| `REQUEST_URI` + `apache_match: rule_pattern` (NG-027) | `$uri` | Normalized decoded path only, matching Apache's per-dir RewriteRule path semantics |
| `HTTP_COOKIE` / `HTTP_USER_AGENT` / `HTTP_REFERER` | `$http_cookie` / `$http_user_agent` / `$http_referer` | Direct equivalents |
| `REQUEST_METHOD` | `$request_method` | Direct equivalent |

Patterns are shared PCRE from the registry (no literal spaces/`#` by construction);
this was verified empirically per rule (isolated positives), including `%00`,
backslash (`\x5c`), double-encoded traversal, and oversized values (with raised
`large_client_header_buffers` in the test harness).

## Trade-offs accepted

- **No runtime exclusions:** Nginx maps cannot consume E-flag-style per-request
  exclusions. Documented workaround: comment out the rule's map+if pair in a locally
  maintained copy. This is weaker than the Apache edition and is stated in user docs.
- **`if` in server context:** used only with `set` + `return` (the safe subset);
  first match wins, preserving registry order and attribution.
- **Header-buffer limits:** NG-015/NG-024 only fire when server operators raise
  `large_client_header_buffers`; otherwise Nginx answers 414 first (still safe).

## Non-decisions

- LiteSpeed/OpenLiteSpeed and Caddy are **not** covered by this edition and remain
  unverified (no test environment). Loading the maps on OLS is plausible via its
  `.htaccess` rewrite loader for the Apache files, but no claim is made.
- No Nginx-specific rules were added; the rule *set* is identical to Apache's.
  Platform-specific findings (normalization differences) would justify future
  registry metadata, not silent pattern forks.
