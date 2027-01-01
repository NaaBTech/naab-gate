# NaaB Gate for Nginx

The Nginx edition is generated from the same canonical registry
(`rules/registry/rules.json`) as the Apache edition. Patterns are shared;
the enforcement layer is native Nginx (`map` + server-level `if`/`return`),
designed and tested independently — not a transliteration of Apache rewrite
semantics. Design records: `docs/architecture/nginx-edition.md` and
`docs/architecture/modes-logging-exclusions.md`.

## Files

| File | Context | Purpose |
|---|---|---|
| `dist/nginx/naab-gate-mode.conf` | `http {}` | Execution mode map (`blocking` default, `monitor`, `disabled`; fail-safe to `blocking`) |
| `dist/nginx/naab-gate-exclusions-maps.conf` | `http {}` | Generated scoped exclusions from user-managed `config/nginx/exclusions.json` |
| `dist/nginx/naab-gate-maps.conf` | `http {}` | One `map` per core rule (oversized patterns split into sub-maps + combiner); yields the rule ID on match |
| `dist/nginx/naab-gate-server.conf` | `server {}` | Single enforcement gate: respects mode + exclusions, sets attribution vars, returns 403 only in `blocking` |
| `dist/nginx/naab-gate-bots-maps.conf` + `naab-gate-bots-server.conf` | http/server | Optional NG-101...103 (off by default) |
| `dist/nginx/naab-gate-cookie-maps.conf` + `naab-gate-cookie-server.conf` | http/server | Optional limited cookie NG-104...106 (off by default; installer `--with-cookie`) |
| `dist/nginx/naab-gate-hardening.conf` | `server {}` | Optional sensitive-file denies + security headers |
| `dist/nginx/naab-gate-logging.conf` | `http {}` | Optional structured JSON security log (`log_format naabgate_json escape=json`) |

## Automated safe installation (recommended)

Use `scripts/install_nginx.py` (dry-run by default):

```bash
python scripts/install_nginx.py discover
python scripts/install_nginx.py install --nginx-conf /etc/nginx/nginx.conf --server-conf /etc/nginx/sites-enabled/example.conf
# Review the plan, then apply with automatic backup, nginx -t check, and rollback on failure:
python scripts/install_nginx.py install --nginx-conf /etc/nginx/nginx.conf --server-conf /etc/nginx/sites-enabled/example.conf --yes
# Reload is explicit and only runs after nginx -t succeeds:
python scripts/install_nginx.py install --nginx-conf /etc/nginx/nginx.conf --server-conf /etc/nginx/sites-enabled/example.conf --yes --reload
```

Other subcommands: `status` and `verify` are read-only (`--nginx-conf` required;
no `--yes`); `remove` is dry-run by default, pass `--yes` to apply.
See `--help` for explicit paths, `--with-bots`, `--with-cookie`, `--with-hardening`, and `--with-logging`.

## Manual installation

```nginx
# In nginx.conf, inside http {}:
include /path/to/naab-gate/dist/nginx/naab-gate-mode.conf;
include /path/to/naab-gate/dist/nginx/naab-gate-exclusions-maps.conf;
include /path/to/naab-gate/dist/nginx/naab-gate-maps.conf;
# Optional: include /path/to/naab-gate/dist/nginx/naab-gate-bots-maps.conf;
# Optional: include /path/to/naab-gate/dist/nginx/naab-gate-logging.conf;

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

## Execution modes and structured JSON logging

Set `$naab_mode` to `blocking` (default), `monitor` (logs `would_block` and allows
the request through without later rules blocking it), or `disabled`. Invalid values fail
safe to `blocking`. The mode map and exclusion maps are keyed on `$server_name`
(the FIRST `server_name` of the matched vhost only — wildcard-first vhosts key
on the literal `*.example.org`, a catch-all on `_`; exclusion `hosts` accept
those spellings and trailing-dot forms; config-controlled vhost name), **not** the attacker-controlled `Host` header, so a
spoofed Host cannot select `monitor`/`disabled` or a host-scoped exclusion on a
default/wildcard vhost. Note: Nginx evaluates every rule `map` regex on every
request (including `disabled` mode and excluded rules); `disabled` stops
enforcement, not regex cost.

Full JSON schema, privacy redaction (logs `$uri` without `$args`, no Cookie/Authorization/body),
and trusted-proxy `set_real_ip_from` guidance: [modes-and-logging.md](modes-and-logging.md).

## Rule exclusions (user-managed, survives regeneration)

Do **not** edit generated `dist/nginx/*.conf` files. Manage scoped exclusions in
`config/nginx/exclusions.json` (schema v1), then compile and verify:

```json
{
  "schema_version": 1,
  "exclusions": [
    {
      "rule": "NG-003",
      "hosts": ["example.com"],
      "methods": ["GET"],
      "path_prefix": "/search/",
      "reason": "Legacy documentation search allows SQL keyword examples"
    }
  ]
}
```

```bash
python scripts/nginx_exclusions.py --check
python scripts/build.py
```

The compiler validates rule IDs against `rules/registry/rules.json`, rejects malformed
hosts/methods/paths (including `..` and injection characters) and empty reasons, enforces
segment boundaries when `path_prefix` has no trailing `/`, and produces deterministic
`map "$server_name|$request_method|$uri" $naab_excl_ngXXX` rules in
`dist/nginx/naab-gate-exclusions-maps.conf`.

## Variable mapping (why semantics match)

| Registry target | Nginx variable | Note |
|---|---|---|
| `QUERY_STRING` | `$args` | Raw, undecoded query string |
| `REQUEST_URI` | `$uri` | Decoded, normalized path only (matches Apache `%{REQUEST_URI}`; encoded spellings like `/%2eenv` cannot bypass, query values never fire path rules) |
| `THE_REQUEST` | `$request_uri` | Raw spelling preserved (encoded traversal/backslash/angle brackets) |
| `REQUEST_URI` + `apache_match: rule_pattern` (NG-027) | `$uri` | Normalized decoded path only (same variable; Apache matches the per-directory local path) |
| `HTTP_COOKIE` / `HTTP_USER_AGENT` / `HTTP_REFERER` | `$http_cookie` / `$http_user_agent` / `$http_referer` | Header values |
| `REQUEST_METHOD` | `$request_method` | |

## Limitations

- Same product limits as the Apache edition: no request-body/upload inspection,
  no scoring/rate limiting (see [limitations.md](limitations.md) and
  [advanced-protection.md](advanced-protection.md)).
- Oversized-URL rules (NG-015/NG-024) only fire when Nginx header buffers are
  raised (`large_client_header_buffers`); otherwise Nginx itself answers 414.
- Server-level `if` blocks are evaluated in order until the first match sets `$naab_rule`;
  a single gate at the bottom performs `return 403;` in `blocking` mode. Keep the
  generated order (registry order) for attribution semantics.
- Tested with Nginx 1.31.11 (earlier baseline), Nginx 1.24.0 locally
  (2026-12-28 integration run), and Linux CI (`apt-get install nginx`) for the
  merged v1.1 tree. The 1.1.1/1.1.2 trees are unpublished and still await
  remote CI confirmation on their exact merge commit.
  LiteSpeed/OpenLiteSpeed remain **experimental / unverified** — staging trial only; this edition is not claimed as supported for them.

## Tests

`python tests/integration/run_nginx_tests.py --binary /path/to/nginx` runs the
fixture corpus, full-ruleset negatives, per-rule isolated positives, execution modes,
scoped exclusions, JSON logging, hardening headers, and `install_nginx.py` round-trip
checks with real `nginx -t`.
