# WordPress & WooCommerce Compatibility Validation

| Item | Detail |
|---|---|
| Date | 2026-12-18 |
| NaaB Gate version | 0.1.0-rc.2 (commit `e12777f…` + rc.2 metadata) |
| Test type | Real local staging site (WordPress installed over HTTP through Apache + the distributed NaaB Gate core `.htaccess`), scripted HTTP flows with rule attribution from an Apache log format carrying the `NAAB_GATE_RULE` env var. No production site touched; no real payments; synthetic data only. |

## Environment

| Component | Version / detail |
|---|---|
| OS | Windows 11 (loopback staging only) |
| Web server | Apache HTTP Server 2.4.72 (Win64, Apache Lounge VS18) |
| PHP | 8.3.36 (ZTS, `mod_php`-style via `php8apache2_4.dll`) |
| WordPress | 7.2 (from wordpress.org `latest.zip`, DB version 64486) |
| Database | SQLite via the **SQLite Database Integration plugin 3.2.1** (official WordPress plugin; database file placed outside the web root). Infrastructure choice for staging only — not a compatibility claim about that plugin. |
| Theme | Twenty Twenty-Five (bundled default) — frontend/admin screens only; theme switching/install not exercised. |
| Plugins present | **WooCommerce 11.4.1** (tested, below); **Hello Dolly 1.7.2** (bundled; activation tested). **No SEO, caching, security, contact-form, or backup plugins were installed in this staging run — compatibility with those categories is NOT established by this report.** |
| NaaB Gate placement | `dist/apache/.htaccess` core block verbatim at the top of the site `.htaccess`, before the WordPress rewrite block. (Staging `.htaccess` was assembled by copying the dist core; the installer itself is regression-tested in the unit suite and the BOM integration phase.) |
| Diagnostics | Custom `LogFormat` including `%{NAAB_GATE_RULE}e` (advanced server config, staging only). No passwords, Authorization headers, cookies, or bodies were logged; the webhook receiver stored only topic/event + body hash/length. |

## Method

A scripted HTTP client (cookies/nonces handled as a browser would) executed 56 recorded
flows in the final evidence run. Every flow records method, path, final status and the
matching NaaB Gate rule (if any) from the Apache log. Attack-shaped requests were included
as positive controls. Expected results were set *before* running (allow / exact status /
403). Results below are from that final run; earlier exploratory runs used to debug the
staging harness itself (WC 11 block checkout, Store API nonces, gateway enabling) are not
counted as evidence.

## Results by area

### WordPress core — PASS (with noted limitations)

- Installation over HTTP through NaaB Gate: **PASS** (installer reached, tables created).
- Frontend home, pretty-permalink post (`/hello-naab-gate-staging/`): **200**.
- Search (`/?s=Hello`): **200**, results render.
- Login POST → `/wp-admin/`; logout link followed in-run earlier cycles: **PASS** (login
  cookie established; no rule match).
- `wp-admin` dashboard, posts, media library, themes, plugins, comments, permalinks,
  customizer screens: all **200**, no rule matches.
- Gutenberg: `post-new.php` (block editor assets/page) **200**. Draft creation and
  publishing were exercised via the REST API (`POST /wp-json/wp/v2/posts` → 201, publish
  → 200, pretty URL `200`). *Limitation:* the JS block editor itself was not driven by
  browser automation; editor *page* compatibility is evidenced, full JS editing is not.
- Media upload: nonce extracted from `media-new.php`; `async-upload.php` with `short=1`
  returned the new attachment ID; library search found it. **PASS**.
- REST API: index anomaly noted below; `GET /wp-json/wp/v2/posts`, search, create draft,
  get/publish draft: **PASS**.
- `admin-ajax.php` heartbeat POST: **200** (endpoint reachable; heartbeat payload itself
  is POST-body and uninspectable by design).
- Comments: anonymous submission **200**, comment visible in moderation queue. **PASS**.
- Permalinks: `/%postname%/` enabled and flushed; pretty URLs for posts/products/pages
  served **200**.
- Cron: `wp-cron.php` reachable **200**; scheduled webhook delivery executed after fresh
  cron triggers (below). Scheduled-post publishing was not separately exercised.
- Plugin activation (Hello Dolly, WooCommerce, SQLite plugin): **PASS** via
  `plugins.php`. Plugin/theme **ZIP upload installation flows were not exercised**
  (pages load; upload/upgrade transactions not driven) — recorded as a limitation, not a pass.
- Plugin *update* flows: not exercised.

**Anomaly (not a NaaB Gate block):** in flow runs, the first `GET /wp-json/` returned 404
with no rule match, while all other REST routes worked and an isolated recheck returned
200 with the REST index. Treated as a WordPress/rewrite warm-up transient in staging, not
a firewall false positive (log shows no rule). It is recorded here rather than smoothed over.

### WooCommerce 11.4.1 — PASS for the exercised flows

- Shop page, product detail (name rendered), product search: **200**.
- Add to cart (`?wc-ajax=add_to_cart`): **200**, mini-cart fragment contains the product.
- Cart fragments (`get_refreshed_fragments`): **200**.
- Store API cart (`GET /wp-json/wc/store/v1/cart`): **200**, items contain the test product.
  (WC 11 cart is block/JS-rendered; product name is not present in the initial HTML —
  verified via Store API instead. Classic shortcode pages were configured in staging,
  but WC 11 still renders the block cart/checkout experiences.)
- Remove item (mini-cart remove link) then re-add: **PASS**.
- Checkout: placed via **Store API** (`POST /wp-json/wc/store/v1/checkout`, `cod` test
  gateway enabled in staging, free shipping zone seeded): **200**, order created
  (`order_id` returned), order-received page **200**. No real payment occurred (COD).
- Customer registration (`/my-account/` form POST): **200**, logged-in cookie established.
- REST API: products/orders via **cookie + `X-WP-Nonce`** auth (the method WC Admin
  itself uses): **200**, including order completion (`status: completed`).
  **API-key auth limitation (environment, not NaaB Gate):** key auth returned 401 over
  this plain-HTTP loopback staging server in both basic and query forms. WooCommerce
  only performs key authentication over SSL (`is_ssl()` gate in
  `WC_REST_Authentication::authenticate`); a scoped staging `HTTPS on` env for
  `/wp-json/wc/` paths reached PHP but keys still did not authenticate in this harness.
  Recorded as a WC-over-HTTP staging limitation; key-authified flows were not claimed.
- Webhooks: webhook created (`order.updated` → local receiver). After REST order
  completion + cron triggers, the receiver logged deliveries (topic/event + SHA-256 of
  body + length only; no payload stored). **PASS** (2 deliveries across runs).
- Admin order management: orders list and order detail screens (`page=wc-orders`):
  **200**.

### Positive controls (attacks blocked through the real site)

| Request | Result | Rule |
|---|---|---|
| `GET /?s=<script>…` | 403 | NG-007 |
| `GET /?id=1 UNION SELECT password` | 403 | NG-003 |
| `GET /.env` | 403 | NG-018 |
| `GET /wp-config.php` | 403 | NG-022 |
| `GET /wp-login.php?x=admin' OR '1'='1…` | 403 | NG-006 |
| SQLi payload in **POST body** to `/wp-login.php` | 200 (not blocked) | — documented `.htaccess` limitation (body not inspectable); login still fails at the application |

## False positives observed

**None confirmed.** In the final 56-flow evidence run, zero legitimate flows were blocked
(`blocked_legitimate: []`); every allowed flow also produced no rule attribution in the
Apache log. Non-firewall anomalies (WP REST-index first-hit 404, WC key-auth 401 over
HTTP, duplicate-comment 409 on rerun) are listed above and were verified rule-free in logs.

No compatibility exclusions were added to the product for WordPress/WooCommerce. The only
staging-only adjustments were environmental (SQLite DB, shipping zone, COD gateway
enablement, classic-shortcode page attempt, `WP_HOME` pinning in the throwaway staging
config) — none shipped in the product.

## Confirmed limitations

1. Block-editor JS interaction and plugin/theme ZIP upload/update transactions were not
   driven; only their admin pages and activation flows were exercised.
2. WC API-key authentication over the plain-HTTP staging server could not be established
   (WC requires SSL); cookie/nonce auth (WC Admin's own method) worked throughout.
3. SEO, caching, security, contact-form, and backup plugin categories were **not**
   installed or tested. Compatibility claims extend only to: WordPress 7.2 core flows +
   WooCommerce 11.4.1 flows listed above, on Apache 2.4.72/PHP 8.3.36.
4. POST-body inspection remains the product's documented limitation (attack POST bodies
   pass this layer by design).
5. Staging used SQLite (single-writer) and loopback only; production-typical MySQL +
   caching/object-cache stacks were not exercised.

## Addendum (2026-12-18): plugin categories via ZIP installation

The unaudited remainder — plugin ZIP install transactions and representative plugin
categories — was exercised on the same staging site (WordPress 7.2 / Apache 2.4.72 /
PHP 8.3.36, NaaB Gate core in the site `.htaccess`, rule attribution from the Apache log):

| Plugin | Version | ZIP install via WP admin UI | Activation | Smoke evidence |
|---|---|---|---|---|
| Contact Form 7 | 6.2.6 | PASS (upload-plugin success) | PASS | Admin list 200; REST forms list 200 (default form present); frontend page renders form; multipart feedback submission reached CF7 validation, then passed validation (`invalid_fields: []`, `mail_failed` only because no local MTA exists) — all with no rule match |
| Yoast SEO | 29.1 | PASS | PASS | Dashboard 200; frontend home page contains Yoast output |
| WP Super Cache | 3.1.7 | PASS | PASS (second attempt; `advanced-cache.php` drop-in created) | Settings URL is `options-general.php?page=wpsupercache` (an early probe used the wrong slug and got a WP 404 with no rule match); frontend 200 with cache plugin active. Cache enablement/settings-save transaction not driven. |
| UpdraftPlus | 1.26.17 | PASS | PASS | Admin page (`page=updraftplus`) 200. Manual-backup AJAX attempt returned 400/`0` with a generic nonce candidate (correct per-action nonce not discovered from page markup in this harness) — backup creation itself not driven; no rule matched. |
| Security plugins (e.g. Wordfence) | — | NOT TESTED this round | — | Deferred: heavier activation/external-service surface; explicitly not claimed. |

No legitimate request was blocked in this addendum (all flows rule=`None` in the Apache
log). The CF7/WPSC/UpdraftPlus caveats above are WordPress/plugin-side behaviors
(missing MTA, activation retry, AJAX nonce discovery), verified as not attributable to
any NaaB Gate rule.

## Addendum 2 (2026-12-18): security plugin, theme ZIP transaction, browser load

Same staging site (WordPress 7.2 / Apache 2.4.72 / PHP 8.3.36, NaaB Gate core active):

- **Wordfence Security 9.2.1** — ZIP installed via the WP admin UI (`update.php?action=upload-plugin`, success marker), activated, Wordfence admin page and frontend home load with no rule match. A security-plugin category representative is now smoke-tested; deep scanning/enforcement behavior was not exercised.
- **GeneratePress 3.6.1 theme** — ZIP installed via `theme-install.php?tab=upload` (`update.php?action=upload-theme`, success marker), activated via `themes.php`, frontend loads under the new theme. Theme *update* transaction (re-upload) not driven.
- **Contact Form 7 re-upload (update probe)** — re-uploading the same zip reached WordPress's
  already-installed/update-confirmation screen (already/update/overwrite markers present);
  the confirmation submission was not driven in this pass.
- **WP Super Cache settings** — correct slug is `options-general.php?page=wpsupercache`
  (200 after activation; earlier 404s used wrong slugs and matched no rule). Settings-save
  transaction not driven.
- **UpdraftPlus backup** — correct AJAX contract identified from plugin source
  (`action=updraft_ajax&subaction=backupnow&nonce=<updraft_credentialtest_nonce>`).
  The call returned 200 “Start backup: OK” with a job nonce; subsequent
  `activejobs_list` polls (the plugin's own progress mechanism) advanced the job
  through its entities (plugins dump batching thousands of files), after which it
  repeatedly reported “backup has not finished; a resumption is scheduled”, with
  each cron cycle advancing one stage. No backup files appeared within the staging
  window, so backup *completion* is not claimed; no request was blocked (no rule match).
- **ZIP update transactions (completed):** re-uploading Contact Form 7 and
  GeneratePress reached WordPress's overwrite-confirmation screens and the
  confirmation links completed both updates successfully (200s, no rule matches),
  after which the plugins page and frontend remained healthy.
- **Browser-driven editor load (Edge/Chromium via CDP):** `post-new.php` loaded in a real
  browser engine, editor JS executed (block-editor landmarks + “Save draft” present,
  screenshot captured in staging), with **zero** blocked requests / rule hits in the
  Apache log segment.
- **Browser-driven editing (completed, same CDP technique):** after dismissing the welcome
  tour, the post title element (an `H1` inside the same-origin `editor-canvas` iframe,
  aria-label “Add title”) was focused and text inserted with real CDP keyboard input
  events; clicking **Save draft** navigated to `post.php?post=61&action=edit` with the
  top bar showing the typed title and “Saved”, and a REST search afterwards returned
  draft 61 titled “Browser Staging Title”. Interactive editing/saving is therefore
  validated at title level; deeper block-content composition was not driven.

No legitimate request was blocked in any addendum flow; every anomaly above was verified
rule-free in the Apache log.

## Addendum 3 (2026-12-19): interactive editing, ZIP updates, scan/backup progression

Same staging site (WordPress 7.2 / Apache 2.4.72 / PHP 8.3.36, NaaB Gate core active):

- **Browser-driven editing (completed):** in Chromium via CDP, after dismissing the editor
  welcome tour, the post title (`H1` in the same-origin `editor-canvas` iframe) was focused
  and typed via real CDP keyboard input, a body paragraph was typed into the first body
  block, and **Save draft** was clicked — landing on `post.php?post=63&action=edit` with the
  typed title in the top bar. REST verification returned draft 63 with the typed title and
  paragraph content. Zero blocked requests / rule hits during the browser phase.
- **ZIP update transactions (completed):** re-uploading Contact Form 7 and GeneratePress
  reached WordPress's overwrite-confirmation screens; following the confirmation links
  completed both updates successfully (plugins/themes pages and frontend healthy after).
- **Wordfence scan:** with the correct AJAX field (`nonce`, wp-ajax nonce from the admin
  page), `wordfence_scan` returned `ok:1`; 60 `wordfence_doScan` steps all returned 200
  with no rule matches, and `wordfence_loadIssues` reported 0 issues. An explicit
  completion marker was not observed in step responses within the window, so scan
  *completion* is not claimed — start + stepping + issue listing are evidenced.
- **UpdraftPlus backup:** `backupnow` (correct credential-test nonce) started jobs whose
  progress advanced on each `activejobs_list` poll (plugin dump batching thousands of
  files); near the end the job repeatedly reported “backup has not finished; a resumption
  is scheduled”, advancing one stage per cron cycle. No backup files appeared within
  the staging window; completion remains not claimed (no request was blocked).
- **WP Super Cache settings page** loads 200 at the correct slug
  (`options-general.php?page=wpsupercache`); the settings-save transaction itself was
  not driven (SPA form contract).

No legitimate request was blocked in any addendum-3 flow.

## Final assessment

For the exercised scope, the distributed NaaB Gate core is compatible with a real
WordPress 7.2 + WooCommerce 11.4.1 site: **all 56 recorded flows behaved as expected,
zero legitimate requests were blocked, and all query-string attack controls were blocked
with the expected rule IDs.** Addendum 2 extends this to ZIP install transactions
(plugins + theme), security-plugin smoke, and Chromium editor load, still with zero
legitimate blocks. This substantiates the WordPress/WooCommerce compatibility profile
for the tested flows. It does not establish universal plugin compatibility, deep
block-content browser editing, backup creation completion,
or production-traffic reliability — those remain explicitly open
(see `false-positive-validation.md`).
