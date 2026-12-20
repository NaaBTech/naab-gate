# NaaB Gate for Nginx

The Nginx edition is generated from the same canonical registry
(`rules/registry/rules.json`) as the Apache edition. Patterns are shared;
the enforcement layer is native Nginx (`map` + server-level `if`/`return`),
designed and tested independently — not a transliteration of Apache rewrite
semantics. Design record: `docs/architecture/nginx-edition.md`.

## Files

| File | Context | Purpose |
|---|---|---|
| `dist/nginx/naab-gate-maps.conf` | `http {}` | One `map` per core rule; yields the rule ID on match |
| `dist/nginx/naab-gate-server.conf` | `server {}` | One `if` per rule: sets `$naab_rule`, returns 403 |
| `dist/nginx/naab-gate-bots-maps.conf` + `naab-gate-bots-server.conf` | http/server | Optional NG-101…103 (off by default) |
| `dist/nginx/naab-gate-hardening.conf` | `server {}` | Optional sensitive-file denies + security headers |

## Installation

```nginx
# In nginx.conf, inside http {}:
include /path/to/naab-gate/dist/nginx/naab-gate-maps.conf;
# Optional: include /path/to/naab-gate/dist/nginx/naab-gate-bots-maps.conf;

# Inside each server {} to protect:
include /path/to/naab-gate/dist/nginx/naab-gate-server.conf;
# Optional hardening:
# include /path/to/naab-gate/dist/nginx/naab-gate-hardening.conf;
# Optional bots:
# include /path/to/naab-gate/dist/nginx/naab-gate-bots-server.conf;
```

Verify and reload:

```bash
nginx -t && nginx -s reload
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/                                  # 200
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"      # 403
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/.env                               # 403
```

## Rule attribution logging

Add a log format in `http {}` (or use it alongside your existing format):

```nginx
log_format naabgate '$time_iso8601 $request_method $request_uri $status $naab_rule';
access_log /var/log/nginx/naabgate-access.log naabgate;
```

Blocked lines end with the rule ID (e.g. `NG-003`); other lines end with `-`
(empty `$naab_rule`). Define `set $naab_rule "";` at the top of each protected
`server {}` if your main access log also references the variable.

## Exclusions

Nginx maps have no per-request exclusion mechanism comparable to Apache's
E-flag capture. To exclude a rule, comment out **both** its `map` block in the
maps file and its `if` line in the server file (regeneration restores them —
treat generated files as build output and prefer a local copy you maintain).
Scoped exclusions (one path only) are not provided by the generated edition;
use `location`-specific includes (include the server file inside selected
`location` blocks only where your architecture allows) or regenerate without
the rule via the build tooling conversation in `scripts/build.py`.

## Variable mapping (why semantics match)

| Registry target | Nginx variable | Note |
|---|---|---|
| `QUERY_STRING` | `$args` | Raw, undecoded query string |
| `REQUEST_URI` | `$request_uri` | Raw original target incl. query string |
| `THE_REQUEST` | `$request_uri` | Raw spelling preserved (encoded traversal/backslash/angle brackets) |
| `REQUEST_URI` + `apache_match: rule_pattern` (NG-027) | `$uri` | Normalized decoded path only |
| `HTTP_COOKIE` / `HTTP_USER_AGENT` / `HTTP_REFERER` | `$http_cookie` / `$http_user_agent` / `$http_referer` | Header values |
| `REQUEST_METHOD` | `$request_method` | |

## Limitations

- Same product limits as the Apache edition: no request-body/upload inspection,
  no scoring/rate limiting (see [limitations.md](limitations.md)).
- Oversized-URL rules (NG-015/NG-024) only fire when Nginx header buffers are
  raised (`large_client_header_buffers`); otherwise Nginx itself answers 414.
- Server-level `if` blocks are evaluated in order until the first match returns 403;
  keep the generated order (registry order) for attribution semantics.
- Tested with Nginx 1.31.11 (Windows, local harness) and the Linux CI job
  (`apt-get install nginx`). LiteSpeed/OpenLiteSpeed remain **unverified** —
  this edition is not claimed for them.

## Tests

`python tests/integration/run_nginx_tests.py --binary /path/to/nginx` runs the
fixture corpus, full-ruleset negatives, and per-rule isolated positives against
a real Nginx (269 checks at time of writing).
