# AGENTS.md — NaaB Gate persistent engineering instructions

Read this file first in every new session, then `docs/roadmap/PROJECT-ROADMAP.md` and
`docs/roadmap/DEVELOPMENT-STATUS.md`. Verify Git/CI state live; never rely on this file
alone for current hashes.

## 1. Project purpose and boundaries

NaaB Gate (by NaaB Tech) is an independent, lightweight web request firewall for
Apache 2.4 (`mod_rewrite` in `.htaccess` context) and Nginx (generated `map`+server edition).
It blocks suspicious URL/query/header request shapes before PHP runs. It is **not** ModSecurity/CRS,
has no POST-body/upload inspection, no anomaly scoring, and no rate limiting. Never claim otherwise.
Security over feature count; a change that breaks legitimate traffic is a regression.

## 2. Current architecture

- Canonical rules: `rules/registry/rules.json` (36 rules in 1.1.2 tree: 30 core NG-001…NG-030 + 3 optional bots NG-101…103 + 3 optional limited cookie NG-104…106; published 1.0.0 has 32; 1.1.0/1.1.1/1.1.2 unpublished).
- `scripts/build.py` validates the registry and generates `dist/apache/` and `dist/nginx/` artifacts.
  Never hand-edit generated rule blocks.
- Artifacts: Apache core `.htaccess`, optional bots, optional hardening, optional WordPress profile,
  optional JSON logging config (`dist/apache/naab-gate-logging.conf`); Nginx mode/exclusions/core/bots
  `map`+server configs, optional hardening snippet, and optional JSON logging config
  (`dist/nginx/naab-gate-logging.conf`).
- Execution modes: `blocking` (default, fail-safe), `monitor` (`would_block`), `disabled`
  (plus legacy Apache `NAAB_GATE_DISABLE=1`). Unified single enforcement gates on both servers.
- Nginx exclusions: user-managed `config/nginx/exclusions.json`, validated & compiled by
  `scripts/nginx_exclusions.py`.
- Installers: `scripts/install.py` (Apache `.htaccess`, marker state machine, E-flag exclusions,
  BOM refusal, byte-exact round trips, guided interactive mode) and `scripts/install_nginx.py`
  (discovery, dry-run default, backups, atomic writes, `nginx -t` + rollback, explicit `--reload`).
- Quality, security & release tooling: `scripts/evaluate_rules.py`, `scripts/validate_metadata.py`,
  `scripts/package_release.py` (emits `MANIFEST.json`), `scripts/compare_benchmarks.py`,
  `tests/security/check_regex_safety.py`, `tests/fuzz/fuzz_rules.py`, `tests/soak/soak_test.py`.
- Tests: unit (`tests/unit`), real-Apache integration (`tests/integration/run_apache_tests.py`,
  binary-managed harness with local TypesConfig), real-Nginx integration
  (`tests/integration/run_nginx_tests.py`), fixtures (`tests/fixtures/requests.json`),
  independent corpora (`tests/corpus/malicious.json`, `tests/corpus/benign.json`).
- CI: `.github/workflows/ci.yml` (build+exclusions+regex+fuzz+eval+metadata+unit, Linux Apache
  integration, Linux Nginx integration, Apache/Nginx benchmark artifacts), `scheduled.yml` (weekly),
  `release-validate.yml` (`workflow_dispatch`, no auto-publish), and `soak-scheduled.yml`.

## 3. Repository structure

```
rules/registry/ rules/apache/ rules/nginx/ rules/profiles/   canonical sources
config/nginx/                                                 user-managed Nginx exclusions
dist/apache/ dist/nginx/                                      generated (build-checked)
scripts/                                                      build, install, eval, validate, package
tests/{unit,integration,fixtures,corpus,fuzz,security,soak,performance}  suites + corpora
docs/{en,fa,research,architecture,roadmap}                    documentation
.github/workflows/                                            CI
```

## 4. Supported environments

- **Supported:** Apache HTTP Server 2.4.x (`mod_rewrite`, `.htaccess` enabled,
  effective `FollowSymLinks` or `SymLinksIfOwnerMatch`, shared hosting/VPS) and
  Nginx (generated `map`+server edition; tested on 1.31.11 locally and Linux CI).
- **Staging-validated:** WordPress 7.2 + WooCommerce 11.4.1 on Apache 2.4.72/PHP 8.3.36
  (see `docs/research/wordpress-woocommerce-compatibility.md`).
- **Experimental / unverified (never claim supported):** LiteSpeed Enterprise and OpenLiteSpeed (`.htaccess` core may be tried on staging only; no live LiteSpeed test yet). Caddy/IIS unsupported.

## 5. Canonical rule-management process

Registry-first: edit `rules/registry/rules.json` (metadata, rationale, positive/negative
examples) → `python scripts/build.py` → unit tests → run Apache integration suite →
update rule reference (`docs/en/rule-reference.md` table is generated from the registry;
`scripts/` has no doc generator — regenerate the table when rules change).

## 6. Build and test commands

```bash
python scripts/build.py --check
python scripts/nginx_exclusions.py --check
python -m unittest discover -s tests/unit -v
python tests/security/check_regex_safety.py --budget-ms 50
python tests/fuzz/fuzz_rules.py --seed 42 --iterations 1000 --budget-ms 50
python scripts/evaluate_rules.py --fail-on-fp --output-dir eval-reports
python tests/integration/run_apache_tests.py --binary /path/to/httpd   # real Apache required
python tests/integration/run_nginx_tests.py --binary /path/to/nginx    # real Nginx required
python scripts/check_links.py
python scripts/validate_metadata.py
python scripts/package_release.py --verify   # verifies EXISTING dist-release artifacts; --build-and-verify to build first
```

## 7. Security engineering requirements

- Evidence-based rules: threat, rationale, Apache normalization checks (QUERY_STRING vs
  REQUEST_URI vs THE_REQUEST), encoding behavior, FP scenarios, positive+negative examples,
  real-Apache verification, interaction checks (isolated positives + full-ruleset negatives).
- Avoid broad regex/ReDoS, blanket CMS exclusions, blind IP/UA blocking (never block curl
  or search crawlers by default), unverified encoding assumptions.
- Never log passwords, Authorization headers, full cookies, session tokens, or POST bodies.
- Serious vuln in NaaB Gate itself: private branch, narrow fix, regression test, PR, responsible disclosure (SECURITY.md).

## 8. Installer safety requirements

Dry-run default; backup before modification; never replace whole `.htaccess`; exact marker
grammar with permissive candidate detection failing closed on near-matches; no duplicate
managed blocks of any kind; BOM refused; unrelated content preserved; byte-exact
install/remove round trips (LF/CRLF); clear diagnostics. Upgrades must inspect installed
version/markers, preserve unrelated rules, back up, plan explicitly, and offer rollback.

## 9. Documentation standards

English canonical; Persian (`docs/fa/`) kept accurate at summary fidelity for user-facing
guides. README/CHANGELOG/rule-reference must match implementation and test counts.
Never advertise unsupported features. Docs-only changes still need link checks.

## 10. Branch and commit conventions

`main` (verified integration/release only), `release/<version>`, `qa/<milestone>`,
`feature/<desc>`, `fix/<desc>`, `security/<desc>`. Work on isolated branches; PRs into
`main`; merge when CI passes and scope is authorized; never force-push or rewrite history;
preserve release branches/tags.

## 11. Release management workflow

Semver with pre-release identifiers. RC/stable flow: isolated release branch → full local
verification → CI green on exact commit → distribution package + SHA256SUMS (verify by
extracting the *downloaded* asset) → annotated tag `vX.Y.Z[-rc.N]` at verified commit →
private GitHub Pre-release (or Release for stable) with assets. Never tag an unverified
commit; never move an existing tag. Package script: `scripts/package_release.py`.

## 12. Current known limitations

- No POST-body/upload/JSON inspection (`.htaccess` mod_rewrite cannot).
- TRACE/CONNECT handled by Apache core before rewrite (TRACE needs server-level
  `TraceEnable off`; NG-026 is TRACK-only).
- SetEnv exclusions do not work for per-dir rewrite — E-flag capture is the mechanism.
- Production-like long-duration FP soak outstanding. (Browser-driven Gutenberg,
  plugin/theme ZIP flows, and sample SEO/cache/security/form/backup plugins were
  staging-tested with stated limits — see docs/en/wordpress.md.)
- WooCommerce API-key auth over plain HTTP unvalidated (WC requires SSL).
- LiteSpeed/OpenLiteSpeed experimental and unverified; staging trial only, no support claim.

## 13. Outstanding roadmap tasks

See `docs/roadmap/PROJECT-ROADMAP.md`. Headline: production-like FP validation with
rule attribution, browser-driven WP flows, plugin-category staging, LiteSpeed test
environment, performance comparisons for optional modules.

## 14. Permission and authorization boundaries

Autonomous within charter scope (engineering, tests, docs, branches, PRs, RC/stable
releases when acceptance criteria pass). **Owner approval still required for:** making the
repository public, publishing to external package registries, changing license/trademark,
deploying to production sites, modifying production server config, telemetry, real customer
data, real payments, spending money, deleting important branches/history, weakening security.

## 15. Resuming unfinished work

Read this file + roadmap + status; `git status`, branch refs, and latest CI runs live;
resume from `docs/roadmap/DEVELOPMENT-STATUS.md` "next highest-priority task". Do not
redo completed research or repeat completed validation without a technical reason. At
session end, update DEVELOPMENT-STATUS.md (completed, tested, hashes, CI ids, blockers, next actions).
