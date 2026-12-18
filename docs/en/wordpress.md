# WordPress notes

NaaB Gate core is CMS-agnostic. The optional WordPress profile adds two WordPress-specific
denies (readme, installer) — it never disables core rules and never bypasses `wp-admin`.

## Placement

WordPress in the web root: paste the core block at the top of the root `.htaccess`, before
`# BEGIN WordPress`. WordPress in a subdirectory: use that subdirectory's `.htaccess`.
The profile file (if used) goes immediately after the core block.

## Request shapes tested against real Apache (fixtures)

Passing (not blocked) — representing normal WordPress operation:

- `/wp-admin/` and admin screens, `/wp-login.php` incl. `redirect_to` parameters and POST login
- `/wp-admin/admin-ajax.php?action=heartbeat` (and other `action=` values)
- REST API: `/wp-json/wp/v2/posts?per_page=10&search=…` (incl. percent-encoded Unicode)
- Feeds (`/feed/`), uploads paths (`/wp-content/uploads/2026/01/photo.jpg`)
- WooCommerce-shaped AJAX (`?wc-ajax=add_to_cart&product_id=42`)

Blocking (403):

- Attack-shaped query strings on any endpoint, including `admin-ajax.php` actions carrying
  SQLi/XSS payloads — WordPress AJAX is not exempted wholesale.
- Direct hits on `wp-config.php` backups, `.env`, dumps (core NG-018/021/022).
- With the profile: `/readme.html` and `/wp-admin/install.php` (post-setup).

**Honest boundary:** these are WordPress-*shaped* requests against a fixture site, not a
live WordPress + theme + plugin soak test. A full live-stack matrix (major page builders,
WooCommerce checkout, common security/cache plugins) is remaining work for 1.0.0 — if a
plugin flow breaks, use a scoped exclusion (configuration.md), never a blanket admin bypass.

## POST bodies and media uploads

File uploads and form submissions travel in POST bodies, which this edition does not inspect
(limitations.md). Upload safety still depends on WordPress/plugin validation and server PHP
settings. To stop *execution* of uploaded PHP, place the uploads-directory guard from the
profile file's comments inside `wp-content/uploads/.htaccess` (merge with any existing file
there — cache plugins put rules in that directory too).

## XML-RPC

Core does not block `xmlrpc.php` (generic product; Jetpack/mobile apps may need it). If your
site does not need XML-RPC, uncomment the deny block in the WordPress profile. If you use
Jetpack, allowlist its **current** ranges from `https://jetpack.com/ips-v4.txt` at install
time — copied IP lists go stale.

## Known interactions

- Security plugins that embed their own `.htaccess` firewall blocks: keep one signature
  layer to preserve attribution (troubleshooting.md).
- Site search returning results for the literal phrase "union select": scoped NG-003
  exclusion on the search endpoint (profile file section 5 has the snippet).
