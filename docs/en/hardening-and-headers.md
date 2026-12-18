# Hardening module and security headers

The hardening module is **not** the firewall. It is a set of Apache configuration directives
that reduce exposure independently of request filtering. It ships separately because its
directives need `AllowOverride` permissions the core block does not (see table).

## Directives and requirements

| Directive block | Needs | Effect |
|---|---|---|
| `<FilesMatch "^\.ht">` deny | `AllowOverride FileInfo` (typical) | Defense-in-depth for `.htaccess`/`.htpasswd` (Apache's default config already denies these; custom configs sometimes don't) |
| `<FilesMatch>` deny for `.env` (templates carved out), `*.sql/*.bak/*.old/*.orig/*.save`, `*~`, `error_log`/`php_errorlog` | same | Stops direct reads of secrets/dumps/logs even if a rewrite rule is excluded. `.env.example/.sample/.template` stay public, matching NG-018. |
| `Options -Indexes` | `AllowOverride Options` | No directory listings. If your host forbids it, comment the line out — most hosts already disable indexes server-wide. |
| Security headers (`mod_headers`) | `mod_headers` loaded + permitted | See below. |

Both authz generations are guarded (`mod_authz_core` 2.4 style, with 2.2 compat fallback),
following the pattern proven by htpw — written independently for NaaB Gate.

## Headers set by default

| Header | Value | Notes |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Prevents MIME sniffing. |
| `X-Frame-Options` | `SAMEORIGIN` | Clickjacking friction; CSP `frame-ancestors` is the modern successor if you later add CSP. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Limits referrer leakage to origins. |
| `X-Permitted-Cross-Domain-Policies` | `none` | Blocks Flash/PDF cross-domain policy abuse. |
| `X-XSS-Protection` | `0` | Disables the legacy XSS auditor (modern guidance: the auditor itself was exploitable; CSP is the replacement). |
| `Strict-Transport-Security` | `max-age=63072000` (**host-only**, HTTPS only via `expr=%{HTTPS} == 'on'`) | Never set HSTS over plain HTTP. The shipped default deliberately omits `includeSubDomains`: with it, browsers force HTTPS for **every subdomain** for two years — including HTTP-only or externally hosted subdomains you may not control, which then break. The `includeSubDomains` variant ships only as a commented opt-in in the hardening file; enable it only after verifying correct HTTPS on every affected subdomain. |

**No `Content-Security-Policy` is set.** A wrong CSP breaks themes, plugins, analytics and
embeds in ways that are hard to debug from the server side. If you want CSP:

1. Start in report-only mode on a staging copy, with a permissive policy:
   `Content-Security-Policy-Report-Only: default-src 'self'; …` and collect violations.
2. Tighten directive by directive (`script-src`, `style-src`, `img-src`, `connect-src`,
   `frame-ancestors 'self'`, `object-src 'none'`, `base-uri 'self'`).
3. Remove `'unsafe-inline'`/`'unsafe-eval'` only when your stack tolerates it
   (WordPress/plugin JS often does not without nonces — that is application work, not
   `.htaccess` work).
4. Ship enforcing CSP only after a clean report-only soak.

## PHP execution in upload directories

Generic roots have no standard upload path, so the core/hardening files cannot set this.
Per-directory template (place in the uploads directory's own `.htaccess`, merging with
existing content): see the commented template in
`dist/apache/wordpress.htaccess.optional` section 4, plus `docs/en/wordpress.md`.
Note `php_flag engine off` only works under mod_php; under PHP-FPM use server config
(`security.limit_extensions` / nginx-equivalent) instead — an `.htaccess` `php_flag`
line is silently ignored there, so do not rely on it alone.

## Deliberately absent

`ServerSignature`/`ServerTokens` are **invalid in `.htaccess`** (server-scope only) and are
therefore documented, not shipped, in advanced.md. Shipping them in a paste-in file is a
classic cause of HTTP 500 on shared hosting.
