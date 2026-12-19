# WordPress notes

NaaB Gate core is CMS-agnostic. The optional WordPress profile adds two WordPress-specific
denies (readme, installer) — it never disables core rules and never bypasses `wp-admin`.

## Placement

WordPress in the web root: paste the core block at the top of the root `.htaccess`, before
`# BEGIN WordPress`. WordPress in a subdirectory: use that subdirectory's `.htaccess`.
The profile file (if used) goes immediately after the core block.

## Validated on a real staging site (WordPress 7.2 + WooCommerce 11.4.1)

A local staging installation (WordPress 7.2, Apache 2.4.72, PHP 8.3.36) was exercised
through the distributed core block with scripted HTTP flows and Apache-log rule
attribution. Full evidence: [wordpress-woocommerce-compatibility.md](../research/wordpress-woocommerce-compatibility.md).

WordPress staging covered installation, frontend pages and pretty permalinks, search,
login/logout, wp-admin screens, Gutenberg editor page load, REST API
(create/publish via `wp/v2`), `admin-ajax.php` heartbeat, media upload + library,
comments + moderation queue, cron trigger, and plugin activation.

WooCommerce staging (11.4.1) covered product browsing/search, cart operations
(add/remove/re-add, fragments, Store API cart), checkout via the Store API with the
COD test gateway (order created, order-received page), customer registration, REST
order management (cookie+nonce), webhook delivery after cron, and admin order screens.

**56 recorded flows passed with zero confirmed false positives.** Attack-shaped query
strings on WordPress endpoints (XSS, UNION SELECT, `.env`, `wp-config.php`, login-QS
tautology) were blocked with the expected rule IDs (NG-007/003/018/022/006).

### Limitations (explicit)

- Browser-driven Gutenberg editing was validated in a real Chromium engine (CDP): the
  editor loads with zero blocked requests, the post title and a body paragraph were
  typed into the editor-canvas iframe and saved via **Save draft** (verified afterwards
  by REST, draft content included the typed paragraph). Deeper block composition
  (multiple blocks, embeds, patterns) was not driven.
- Plugin/theme ZIP installation was tested via the real WP upload UI (Wordfence,
  GeneratePress theme, plus CF7/Yoast/WP Super Cache/UpdraftPlus in the research
  addenda), and CF7 + GeneratePress **update** transactions were completed via
  WordPress's overwrite-confirmation links. Settings-save transactions (e.g. WP Super
  Cache) and UpdraftPlus backup *completion* were not driven to completion in staging
  (backup job starts and progresses via its own AJAX polling/resumption; no files
  appeared within the staging window).
- Representative plugin categories were smoke-tested via real ZIP uploads through the
  WP admin UI (Contact Form 7 6.2.6, Yoast SEO 29.1, WP Super Cache 3.1.7, UpdraftPlus
  1.26.17, Wordfence Security 9.2.1: install + activation + admin/frontend checks, zero
  blocks attributed to NaaB Gate; CF7 submission validated end-to-end except local mail
  delivery). No universal plugin compatibility is claimed. See the addenda in
  [wordpress-woocommerce-compatibility.md](../research/wordpress-woocommerce-compatibility.md).
- Production-traffic soak remains outstanding (see
  [false-positive-validation.md](../research/false-positive-validation.md)).
- WooCommerce API-key authentication over plain HTTP was not validated (WooCommerce
  requires SSL for key auth; cookie+nonce auth was used, as WC Admin itself does).

If a plugin flow breaks on your site, use a scoped exclusion (configuration.md),
never a blanket admin bypass.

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
