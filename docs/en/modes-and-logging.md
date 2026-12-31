# Execution Modes and Structured Security Logging

NaaB Gate supports three consistent execution modes on both **Apache 2.4** and **Nginx**.

| Mode | Enforcement | Blocks requests? | Decision value | Typical use |
|---|---|---|---|---|
| `blocking` (default) | Enabled | Yes (`HTTP 403`) | `blocked` | Production enforcement (backward-compatible default) |
| `monitor` | Enabled | No (request proceeds) | `would_block` | False-positive discovery before enabling enforcement |
| `disabled` | Skipped | No | `disabled` | Temporary bypass without uninstalling |

**Fail-safe default:** if the mode variable is unset, empty, or set to an unrecognized value (typo), NaaB Gate defaults to **`blocking`** — it never silently fails open.

**Precedence:** `disabled` > per-rule exclusion > `monitor` / `blocking`.

## Apache 2.4 configuration

Set `NAAB_GATE_MODE` **before** the `# BEGIN NAAB GATE` block using mod_rewrite E-flag capture (never `SetEnv`, which runs too late at fixup time):

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    # Global monitor mode for this .htaccess:
    RewriteRule .* - [E=NAAB_GATE_MODE:monitor]

    # Or scoped to one path prefix only:
    # RewriteCond %{REQUEST_URI} ^/checkout/ [NC]
    # RewriteRule .* - [E=NAAB_GATE_MODE:monitor]

    # Or disable temporarily without uninstalling:
    # RewriteRule .* - [E=NAAB_GATE_MODE:disabled]
</IfModule>
```

First-match-wins is preserved in Monitor Mode: even when the optional bots module is appended after core, a matched core rule keeps its rule ID and never triggers a 403.

### Apache logging limitation (important)

`.htaccess` **cannot** define `LogFormat` or `CustomLog`. On shared hosting without server/VHost config access, NaaB Gate still evaluates modes and sets environment markers (`NAAB_GATE_RULE`, `NAAB_GATE_SEVERITY`, `NAAB_GATE_CONFIDENCE`, `NAAB_GATE_CATEGORY`, `NAAB_GATE_MODE`, `NAAB_GATE_DECISION`), but structured JSON log collection requires an administrator to include `dist/apache/naab-gate-logging.conf` in the `<VirtualHost>` or main Apache config.

### Apache `Action`/CGI internal-redirect logging caveat

When Apache routes PHP via `mod_actions` / `Action` CGI (e.g. `php-cgi.exe`), `ap_internal_redirect()` renames `NAAB_GATE_*` environment variables on the final request struct to `REDIRECT_NAAB_GATE_*`. Verified on Apache `2.4.54` + PHP `8.3.36`:

- `mod_log_config`'s `env=NAAB_GATE_RULE` condition still fires (it evaluates the initial request struct), whereas `env=REDIRECT_NAAB_GATE_RULE` does **not** fire.
- `%{NAAB_GATE_RULE}e` reads the final request struct, so HTTP `200` `monitor` hits under `Action`/CGI log `"-"` while every `%{REDIRECT_NAAB_GATE_*}e` field retains the exact value.
- On blocking (`HTTP 403`) hits, execution stops before `Action` runs, so `%{NAAB_GATE_*}e` is populated normally.
- On single-redirect static front-controller rewrites (`index.html`), `%{NAAB_GATE_*}e` is populated normally.

**Workaround (no spoofing, no extra rewrite cost, zero schema break for default users):** `dist/apache/naab-gate-logging.conf` keeps the default `naabgate_json` format unchanged and provides a commented opt-in `naabgate_json_cgi` format (still gated by `env=NAAB_GATE_RULE`) emitting both primary and `redirect_*` fields for log-shipper coalescing (`field != "-" ? field : redirect_field`).

## Nginx configuration

Include `dist/nginx/naab-gate-mode.conf` in `http {}` (defaults to `"blocking"`), or replace it with your own `map $server_name $naab_mode` file to override globally or per virtual host. Note `$server_name` is the FIRST `server_name` of the matched vhost only: for `server_name example.org *.example.org;` the key is `example.org`; a wildcard-first vhost keys on the literal `*.example.org` and a catch-all on `_`. The same first-name keying applies to exclusion `hosts` entries (wildcard/`_` spellings and trailing-dot forms are accepted there):

```nginx
map $server_name $naab_mode {
    default "blocking";
    staging.example.com "monitor";
    legacy.example.com "disabled";
}
```

Monitor Mode sets `$naab_rule`, `$naab_severity`, `$naab_confidence`, `$naab_category`, `$naab_effective_mode`, `$naab_decision="would_block"`, and `$naab_log="1"`, then allows the request to proceed without returning `403`. Subsequent generated core or bot rules see `$naab_rule` is already set and cannot overwrite or block it.

Include `dist/nginx/naab-gate-logging.conf` in `http {}` and enable conditional logging inside each `server {}`:

```nginx
access_log /var/log/nginx/naabgate-security.jsonl naabgate_json if=$naab_log;
```

## Structured JSON event fields & privacy

Both server-level logging snippets emit one JSON line per matched event:

`timestamp`, `rule_id`, `severity`, `confidence`, `category`, `client_ip`, `host`, `path`, `method`, `user_agent`, `status`, `mode`, `decision`.

Privacy & injection safety guarantees:

- **No query string logged** (`%U` / `$uri` only — secrets, tokens, and reset keys in GET parameters are omitted).
- **No `Cookie`, `Authorization`, or POST body logged.**
- **Log-injection safe:** Nginx uses native `escape=json` (strict RFC 8259 escaping, Nginx 1.11.8+). Apache 2.4 escapes quotes, backslashes, and control bytes in `LogFormat` output (note: non-printable bytes may appear as `\xHH` rather than `\u00HH` in Apache — use a log shipper or JSON-tolerant parser if clients send raw control bytes).
- **Client IP trust:** `%a` (Apache) and `$remote_addr` (Nginx) record the TCP peer address. **Never blindly trust `X-Forwarded-For`.** Configure `mod_remoteip` (`RemoteIPTrustedProxy`) or `ngx_http_realip_module` (`set_real_ip_from`) with your verified proxy/CDN CIDR ranges only.
