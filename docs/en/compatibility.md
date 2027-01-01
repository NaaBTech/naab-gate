# Hosting Environment and Web-Server Compatibility Matrix

Only platforms exercised by the automated test suites are marked **Supported and tested**. Theoretical compatibility is never advertised as verified support.

## 1. Web servers

| Platform | Status | Tested versions / evidence |
|---|---|---|
| Apache HTTP Server 2.4 (`mod_rewrite`, `.htaccess`, effective `FollowSymLinks` or `SymLinksIfOwnerMatch`) | **Supported and tested** | Apache 2.4.72 (Win64), 2.4.54 (Win64, local suite), 2.4.68 (Linux CI) — 309 checks at v1.0.0 |
| Nginx (generated `map`+server edition) | **Supported and tested** | Nginx 1.31.11 (Win, local) and Ubuntu Linux CI (`apt-get install nginx`) — 290 checks at v1.0.0 |
| LiteSpeed Enterprise | **Experimental / unverified** | Staging trial only; no test instance or live rule execution yet, `.htaccess` emulation differs — see [../research/litespeed-compatibility.md](../research/litespeed-compatibility.md). Do not deploy as supported. |
| OpenLiteSpeed | **Experimental / unverified** | Staging trial only; official docs indicate `.htaccess` rewrite loading, but NaaB Gate rules have not been executed on a real OLS binary. Do not deploy as supported. |
| Caddy / IIS | **Unsupported** | Different config/rewrite engines; separate implementations would be required |
| Apache < 2.4 / no `mod_rewrite` / `AllowOverride None` | **Unsupported** | Core block cannot execute |

## 2. Linux distributions (installer & runtime)

| Distribution | Installer (`scripts/*.py`, Python 3 stdlib) | Web server |
|---|---|---|
| Ubuntu Server (22.04 / 24.04) | Expected compatible (Ubuntu CI tested) | Supported via Apache 2.4 / Nginx |
| Debian (12 / 13) | Expected compatible (Debian-lineage CI tested) | Supported via Apache 2.4 / Nginx |
| AlmaLinux / Rocky Linux / RHEL / CentOS Stream | Expected compatible (not CI-tested on RPM hosts) | Apache (`httpd`) / Nginx configs standard; verify SELinux contexts (`restorecon`) and module paths (`mod_rewrite`, `nginx -t`) |

## 3. Hosting control panels (guidance — not panel-CI-tested)

- **cPanel (Apache):** paste `dist/apache/.htaccess` at the top of `public_html/.htaccess` (or run `scripts/install.py` via SSH). Back up first; check `AllowOverride` and file ownership (`user:user`, `0644`). Do not merge `hardening.htaccess.optional` blindly if the host restricts `Options`.
- **DirectAdmin (Apache/Nginx):**
  - *Apache:* same per-domain `.htaccess` placement under `domains/<domain>/public_html/.htaccess`.
  - *Nginx / reverse proxy:* place `http {}` includes in custom global Nginx config (`custom_httpd` / custom templates) and `server {}` includes in domain custom templates — never edit panel-generated files directly so rebuilds do not overwrite your includes.
- **Plesk (Apache/Nginx):**
  - *Apache:* per-domain `.htaccess` in `httpdocs/.htaccess` (when Plesk allows `.htaccess`), or Additional Apache directives.
  - *Nginx:* Additional nginx directives (server scope) plus a custom `http {}` include via `/etc/nginx/conf.d/`.

## 4. Reverse proxies and CDNs

- **Nginx reverse proxy → Apache backend:** either enforce at Nginx edge (faster, sees real request line) or on Apache backend (or monitor mode on one layer). Do not stack two blocking layers without clear rule attribution.
- **Cloudflare / CDN:** verify the edge does not silently decode/normalize attack encodings before forwarding, and **do not blindly trust `X-Forwarded-For`**. Configure `mod_remoteip` (`RemoteIPTrustedProxy`) or `ngx_http_realip_module` (`set_real_ip_from`) with the provider's official, current CIDR list only.

## 5. CMS / Application staging validation

- **WordPress 7.2 + WooCommerce 11.4.1** on Apache 2.4.72 / PHP 8.3.36: 56 recorded flows, 0 confirmed false positives (see [wordpress.md](wordpress.md)).
- Representative plugin smoke tests documented honestly; no universal CMS/plugin compatibility is claimed.
