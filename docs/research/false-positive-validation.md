# False-Positive Validation

> **Historical snapshot — superseded.** Numbers and architecture in this document
> predate the current tree (execution modes, Nginx exclusions/installer, NG-030).
> See `docs/roadmap/DEVELOPMENT-STATUS.md` and `CHANGELOG.md` [Unreleased] for current state.


| Item | Detail |
|---|---|
| Date | 2026-12-18 |
| Scope | Automated corpus (CI) + real WordPress/WooCommerce staging flows (local). **No production traffic was available or used; no production soak result is claimed.** |

## Test plan and evidence sources

1. **Automated Apache corpus (primary evidence).** The integration suite
   (`tests/integration/`) runs 258 checks against real Apache 2.4: legitimate-traffic
   fixtures (`core_allow`, bots/hardening/WordPress allow sets), full-ruleset negative
   examples for every rule, and per-rule isolated positives. This has passed on
   Apache 2.4.72 (Windows, local) and Apache 2.4.68 (Debian, GitHub Actions + auditor).
2. **Registry corpus.** Every rule's positive/negative examples from
   `rules/registry/rules.json` are executed against real Apache/PCRE (not just Python
   `re`): positives isolated per-rule for attribution, negatives against the full ruleset.
3. **Live-shape staging flows.** 56 recorded HTTP flows against a real WordPress 7.2 +
   WooCommerce 11.4.1 site (see `wordpress-woocommerce-compatibility.md`), each with
   Apache-log rule attribution (`NAAB_GATE_RULE` env via custom LogFormat).

## Traffic classes covered

Normal browsing, pretty permalinks, search (incl. exact-phrase quoted and Unicode),
authentication (login/logout/registration), Gutenberg admin loads, REST API
(`wp/v2`, `wc/v3` cookie-auth, Store API cart/checkout), `admin-ajax.php` heartbeat,
media upload + library, comments + moderation, cron triggers, WooCommerce
shop/product/cart/checkout/my-account/admin-order flows, file downloads (generic ZIP),
public template files (`.env.example`, `openapi.yaml`), health-style methods
(OPTIONS/PUT/DELETE), `curl`/search-crawler user-agents (core).

## Results

| Evidence set | Volume | Blocked legitimate | Confirmed false positives |
|---|---|---|---|
| Integration corpus (fixtures + registry, per run) | 258 checks (incl. ~90 negative examples) | 0 unexpected 403s | 0 |
| WordPress/WooCommerce staging flows (final run) | 56 recorded requests | 0 (`blocked_legitimate: []`) | 0 |
| Synthetic volume pass (same staging site) | 810 requests (600 anonymous across 15 public paths ×40 rounds + 210 admin across 7 paths ×30), 1,309 s elapsed, all HTTP 200, 0 errors | 0 | 0 rule hits in the Apache log segment |
| Plugin/theme ZIP + browser pass (same staging site) | 18 recorded install/activation/admin/frontend flows + ZIP update confirmations (plugin + theme) + Chromium editor load, title typing and save (REST-verified draft) | 0 | 0 (all anomalies verified rule-free in log) |
| Attack positive controls (staging) | 5 query-string controls | — (all blocked) | NG-003, NG-006, NG-007, NG-018, NG-022 as expected |

Duration/volume honesty: the staging evidence comes from scripted sessions on
2026-12-18 — dozens of flows plus one synthetic volume pass (810 requests over
~22 minutes at ~0.6 req/s with per-request connection close against the SQLite-backed
staging site; all 200, zero rule hits in the log segment). **There was no multi-day or
production-traffic soak, and none is claimed.** Request volumes above are the complete
evidence base; extrapolating a production false-positive rate from them would be
fabrication. The volume pass used synthetic, representative paths only (public browsing,
search incl. quoted/Unicode/near-miss phrases, REST, Store API cart, login/my-account,
and seven admin screens incl. plugin settings pages) — no credentials or bodies logged.

## Non-firewall anomalies encountered (for completeness)

- `GET /wp-json/` first-hit 404 in flow runs (200 on isolated recheck) — no rule match.
- WooCommerce REST API-key auth 401 over plain-HTTP staging (WC requires SSL for key
  auth) — no rule match; cookie+nonce auth worked.
- Duplicate comment submission on rerun → WP 409 — application behavior, no rule match.
- WC 11 block cart/checkout HTML does not contain product names server-side (JS/Store
  API) — verification used the Store API, which confirmed cart contents.

## Rule IDs involved

- Legitimate traffic blocked: **none** in this evidence base.
- Attack controls blocked: NG-003 (UNION SELECT), NG-006 (tautology), NG-007 (script tag),
  NG-018 (`.env`), NG-022 (config/wp-config) — all via query string/URI, as designed.
- Known *documented* collision classes that staging did not trigger (search endpoints
  containing literal attack vocabulary, backup-named public downloads, `/bin/bash/`
  tutorial slugs) remain documented per-rule in `docs/en/rule-reference.md` with scoped
  E-flag exclusion guidance. They are risks to monitor, not observed failures.

## Compatibility adjustments made

**None to the product.** No rules were loosened, no exclusions added, and no categories
disabled based on staging. Staging-only environmental choices (SQLite DB, free shipping
zone, COD enablement, Store API checkout instead of JS-driven block checkout) are
documented in the compatibility report and are not product configuration.

## Conclusion

Within the available evidence — a 258-check automated corpus green on Windows and Linux
Apache, plus 56 real WordPress/WooCommerce flows with zero legitimate blocks — NaaB Gate
shows no false positives. A production false-positive rate **cannot** be claimed from
this evidence; the first real-world deployments should run with the advanced logging
(`NAAB_GATE_RULE`) enabled and a scoped-exclusion workflow ready (see
`docs/en/logging.md` and `docs/en/troubleshooting.md`).
