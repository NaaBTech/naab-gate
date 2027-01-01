# Configuration

NaaB Gate's core has no configuration file and no runtime dependencies. Configuration happens
in your `.htaccess`, **before** the `# BEGIN NAAB GATE` block, using three mechanisms:
optional modules, per-rule exclusions, and the emergency off-switch.

## Optional modules

| File | Contents | Enable when |
|---|---|---|
| `dist/apache/bots.htaccess.optional` | NG-101…103: scanner UA signatures, encoded NUL/CRLF in UA/referrer | You want scanner friction and accept that User-Agent is spoofable noise-reduction only. Never blocks `curl`, browsers, or search crawlers. |
| `dist/apache/cookie.htaccess.optional` | NG-104…106: limited script/event-handler, SQLi and traversal/stream-wrapper payloads in the Cookie header | Only after staging/monitor review. Off by default because session/token and preference cookies are false-positive-prone; never log full cookies. |
| `dist/apache/hardening.htaccess.optional` | `<FilesMatch>` denies (.ht*, .env, dumps, logs), `Options -Indexes`, security headers | Your host's `AllowOverride` permits `Options` and `Header` — test on staging first; if the site 500s, comment out the `Options` line, then the header block (see troubleshooting). |
| `dist/apache/wordpress.htaccess.optional` | WordPress readme/installer denies + commented examples | WordPress sites only. |

Append an optional file's contents **after** the core block. Removing it later is just
deleting that text (each file has its own BEGIN/END markers).

## Per-rule exclusions (false-positive handling)

Exclusions use mod_rewrite **E-flag capture**, placed before the core block:

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On

    # Rule NG-003 off everywhere:
    RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]

    # Rule NG-003 off only under /search/ (preferred — narrowest scope):
    # RewriteCond %{REQUEST_URI} ^/search/ [NC]
    # RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]
</IfModule>
```

**Why not `SetEnv`?** `SetEnv` is applied by mod_env at fixup time, *after* per-directory
rewrite has already evaluated its conditions — verified on Apache 2.4.72, a
`RewriteCond %{ENV:X} !^1$` guard does not see a `SetEnv X 1` value on the first pass, so
SetEnv-based exclusions silently fail. E-flag capture sets the variable inside the same
rewrite pass, before the core block runs. This was established by experiment, not assumed;
see the test suite phases `exclusion` / `exclusion-scoped`.

Rules for using exclusions:

- Reproduce the false positive first and identify the rule (see troubleshooting).
- Scope as narrowly as possible (a path prefix, not the whole site, if you can).
- One exclusion per rule ID; the env var is `NAAB_GATE_EXCLUDE_<ID without dash>`.
- Re-test after adding: the excluded shape should pass, unrelated attacks should still 403.

## Execution modes (`blocking`, `monitor`, `disabled`)

NaaB Gate supports three consistent execution modes on both Apache and Nginx:

- `blocking` (default, and fail-safe for invalid values): blocks matching requests with `403`.
- `monitor`: detects and records matched rules as `would_block` without blocking.
- `disabled`: skips NaaB Gate inspection without uninstalling.

On Apache, set `NAAB_GATE_MODE` before the core block via E-flag:

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule .* - [E=NAAB_GATE_MODE:monitor]
</IfModule>
```

Full mode precedence, Nginx configuration, JSON log schemas, privacy redaction, and
trusted-proxy guidance: [modes-and-logging.md](modes-and-logging.md).

## Emergency off-switch

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule .* - [E=NAAB_GATE_DISABLE:1]
</IfModule>
```

Placed before the core block, this legacy shortcut disables every core, bots and cookie rule
(equivalent to `NAAB_GATE_MODE:disabled`). It is a debugging aid for diagnosing a
suspected false positive ("is it NaaB Gate at all?") — the site is unprotected while it
is present. Remove it as soon as diagnosis is done.

## What you should not configure

- Do not edit patterns inside the generated block. Generate from the registry instead
  (`python scripts/build.py` after editing `rules/registry/rules.json`) — hand edits are
  overwritten on update and break the build check.
- Do not add `RewriteBase /` — the block is intentionally base-path-free.
- Do not stack another signature firewall (8G/7G) in the same `.htaccess`; overlapping
  403s make attribution impossible.
