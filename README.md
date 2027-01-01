<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/naab-gate-logo-dark.svg">
    <img src="assets/brand/naab-gate-logo-light.svg" alt="NaaB Gate" width="520">
  </picture>
</p>

**NaaB Gate – Lightweight Web Request Firewall** — an independent security product by **NaaB Tech**.

> Stop malicious requests before they reach your application.

NaaB Gate blocks suspicious HTTP requests at the web-server level, before PHP or your
application runs — for Apache 2.4 (`.htaccess`) and Nginx (generated `map`+server edition).
No database, no PHP runtime, no root access for the Apache edition. Built for personal and
business websites, WordPress, PHP applications, shared hosting, and VPS/dedicated servers.

> **Status: Beta — published 1.0.0; 1.1.2 in this tree, not yet published.**
> **Start here:** [Quick start](#quick-start) · [Simple guide (EN)](docs/en/simple-guide.md) ·
> [راهنمای ساده فارسی](docs/fa/simple-guide.md) · [Limitations](docs/en/limitations.md)

**Why not just Cloudflare Free, ModSecurity, or Wordfence?** If you can put a CDN/WAF in
front of your site, run ModSecurity with CRS on your server, or use a maintained WordPress
security plugin, do that — each sees more of the request (including POST bodies) than an
`.htaccess` ruleset can. NaaB Gate is for the common case where none of those is available:
shared hosting with no root, no server modules, and no appetite for a heavy plugin. It trades
depth for zero-install, auditable, corpus-tested blocking of common attack shapes in the URL
and query string, and it says plainly what it cannot inspect.

**Latest published release:** `1.0.0` — tag `v1.0.0` pointing to commit
`9057be7` (GitHub Actions CI `50745004015` green: build **PASS**, unit **39/39**,
Apache integration **309/309**, Nginx integration **290/290**; release assets verified
by download + SHA-256). See [CHANGELOG.md](CHANGELOG.md).

**Current version in this tree: `1.1.2`** (2026-12-28; not yet tagged or published —
latest published release remains `1.0.0` above; `1.1.0` and `1.1.1` were likewise never
tagged or published and are superseded by this tree). It adds execution modes (`blocking`,
`monitor`, `disabled`), structured JSON security logging configs, user-managed Nginx
exclusions (`config/nginx/exclusions.json`), automated safe Nginx installer
(`scripts/install_nginx.py`), independent attack/benign corpora, deterministic fuzzing,
regex safety checks, rule quality evaluator (`scripts/evaluate_rules.py`), metadata
consistency checker (`scripts/validate_metadata.py`), expanded compatibility/release
documentation, and optional ModSecurity/CRS integration guidance (not bundled).
It also adds rule NG-030 (shell command injection) and encoded-spelling matching
for raw-target rules (both encoded letter cases, encoded punctuation, comment
separators, exact encoded character classes). The Apache installer upgrades an
existing core block in place. Registry, generated markers, and the release archive
(`naab-gate-1.1.2-apache.zip`, 75 members including the Nginx edition, registry,
and build/exclusions tooling) all self-identify as `1.1.2`. The 2026-12-28 deep
review widened bypass coverage, narrowed the NG-001 CRLF rule so ordinary multiline
form values pass, split oversized Nginx maps, and hardened installers/package
verification; see CHANGELOG [1.1.2].

WordPress 7.2 / WooCommerce 11.4.1 staging validation is complete (see
[docs/en/wordpress.md](docs/en/wordpress.md)) — distinct from the still-outstanding
long-duration production-like false-positive soak. LiteSpeed/OpenLiteSpeed remain
**unverified** and are not claimed as supported (see
[docs/en/compatibility.md](docs/en/compatibility.md)).

## Quick start

```bash
python scripts/install.py   # guided interactive mode (asks, shows plan, applies only on "y")
# Backup your .htaccess first! (or use the subcommands; install auto-backs-up)
python scripts/install.py install --target /path/to/site/.htaccess       # dry-run plan
python scripts/install.py install --target /path/to/site/.htaccess --yes # apply (auto-backup)

curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/                                  # 200
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"      # 403
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/.env                              # 403
```

**Simplest path (no shell needed):** back up `.htaccess`, paste the whole
`dist/apache/.htaccess` at the top of your site's `.htaccess`, done — ignore all
`.optional` files. Full beginner walkthrough (EN/FA):
[docs/en/simple-guide.md](docs/en/simple-guide.md) ·
[docs/fa/simple-guide.md](docs/fa/simple-guide.md)

Manual install, updating, and rollback: [docs/en/installation.md](docs/en/installation.md).

## What it does / does not do

- **Does:** 30 core conservative, corpus-tested rules (+ 3 optional bots rules and 3 optional limited cookie rules NG-104…106, off by default;
  29 core in published 1.0.0) against query-string SQLi/XSS/code-injection
  shapes, traversal (incl. double-encoded), sensitive-file access (`.env`, VCS metadata,
  dumps, config), malformed/oversized requests, cookie CRLF/NUL in core; limited cookie SQLi/XSS/traversal payloads only in the opt-in cookie module, TRACK method —
  each with a stable ID (`NG-001`…), severity/confidence metadata, per-rule exclusions, and
  an emergency off-switch.
- **Does not:** inspect POST bodies/uploads/JSON (impossible in `.htaccess` mod_rewrite),
  score anomalies, rate-limit, or replace ModSecurity/CRS. Full, honest list:
  [docs/en/limitations.md](docs/en/limitations.md). **Read it before relying on NaaB Gate.**

## Performance snapshot

Same-machine, real Apache 2.4.72, static fixture site, loopback (full methodology in
[docs/en/performance.md](docs/en/performance.md)): **≈ +0.5–0.6 ms per legitimate request**
(sequential mean 0.714 ms → 1.330 ms; measured on the pre-1.1.1 29-core-rule
snapshot — the current `.htaccess` is larger and has not been re-benchmarked). On a typical PHP application that is a fraction of a
percent; reproduced by `python tests/performance/bench.py`.

## Documentation

| Topic | English | فارسی |
|---|---|---|
| Simple guide (start here) | [docs/en/simple-guide.md](docs/en/simple-guide.md) | [docs/fa/simple-guide.md](docs/fa/simple-guide.md) |
| Installation | [docs/en/installation.md](docs/en/installation.md) | [docs/fa/installation.md](docs/fa/installation.md) |
| Configuration & exclusions | [docs/en/configuration.md](docs/en/configuration.md) | [docs/fa/configuration.md](docs/fa/configuration.md) |
| Modes & JSON logging | [docs/en/modes-and-logging.md](docs/en/modes-and-logging.md) | [docs/fa/modes-and-logging.md](docs/fa/modes-and-logging.md) |
| Limitations | [docs/en/limitations.md](docs/en/limitations.md) | [docs/fa/limitations.md](docs/fa/limitations.md) |
| Advanced protection (optional ModSecurity/CRS) | [docs/en/advanced-protection.md](docs/en/advanced-protection.md) | [docs/fa/advanced-protection.md](docs/fa/advanced-protection.md) |
| Compatibility matrix | [docs/en/compatibility.md](docs/en/compatibility.md) | [docs/fa/compatibility.md](docs/fa/compatibility.md) |
| Troubleshooting | [docs/en/troubleshooting.md](docs/en/troubleshooting.md) | [docs/fa/troubleshooting.md](docs/fa/troubleshooting.md) |
| Rule reference | [docs/en/rule-reference.md](docs/en/rule-reference.md) | [docs/fa/rule-reference.md](docs/fa/rule-reference.md) |
| Logging | [docs/en/logging.md](docs/en/logging.md) | [docs/fa/logging.md](docs/fa/logging.md) |
| Performance | [docs/en/performance.md](docs/en/performance.md) | [docs/fa/performance.md](docs/fa/performance.md) |
| WordPress | [docs/en/wordpress.md](docs/en/wordpress.md) | [docs/fa/wordpress.md](docs/fa/wordpress.md) |
| Hardening & headers | [docs/en/hardening-and-headers.md](docs/en/hardening-and-headers.md) | [docs/fa/hardening.md](docs/fa/hardening.md) |
| Advanced (server config) | [docs/en/advanced.md](docs/en/advanced.md) | — |
| Nginx edition | [docs/en/nginx.md](docs/en/nginx.md) | [docs/fa/nginx.md](docs/fa/nginx.md) |
| Updating & removal | [docs/en/updating-and-removal.md](docs/en/updating-and-removal.md) | [docs/fa/updating-and-removal.md](docs/fa/updating-and-removal.md) |
| Release process | [docs/en/release-process.md](docs/en/release-process.md) | — |
| Research & architecture | [docs/research/competitive-analysis.md](docs/research/competitive-analysis.md) · [ADR](docs/architecture/architecture-decision-record.md) · [Modes/Logging/Exclusions ADR](docs/architecture/modes-logging-exclusions.md) | — |

## Development

```bash
python scripts/build.py                 # validate registry + regenerate dist/
python scripts/build.py --check         # CI gate: dist must match registry
python scripts/nginx_exclusions.py --check
python -m unittest discover -s tests/unit
python tests/security/check_regex_safety.py --budget-ms 50
python tests/fuzz/fuzz_rules.py --seed 42 --iterations 1000 --budget-ms 50
python scripts/evaluate_rules.py --fail-on-fp --output-dir eval-reports
python scripts/validate_metadata.py
python tests/integration/run_apache_tests.py --binary /path/to/httpd   # real Apache required
python tests/integration/run_nginx_tests.py --binary /path/to/nginx    # real Nginx required
```

Rule changes are registry-first: edit `rules/registry/rules.json` (metadata + positive/
negative examples), run the build, then the Apache integration suite. A rule that blocks
more attacks but breaks legitimate traffic is a regression, not an improvement.

## Community & security

- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy & vulnerability reporting: [SECURITY.md](SECURITY.md)
- Code of Conduct (organization default): [CODE_OF_CONDUCT.md](https://github.com/NaaBTech/.github/blob/main/CODE_OF_CONDUCT.md)
- Support (organization default): [SUPPORT.md](https://github.com/NaaBTech/.github/blob/main/SUPPORT.md)

## License

AGPL-3.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). NaaB Gate is an independent
implementation informed by research into prior art (8G/nG family, BBQ, Deny All, htpw,
ModSecurity/CRS, SamWaf) — see `docs/research/competitive-analysis.md` for provenance and
licence decisions. No upstream ruleset, code, or documentation was incorporated.

## More from NaaB Tech

- [NaaB Tools](https://naabtools.ir) — browser-based everyday and developer tools.
- [NaaB SysCheck](https://github.com/NaaBTech/naab-syscheck) — single-file PHP server and hosting diagnostics.
- [NaaB Security Checklist](https://github.com/NaaBTech/naab-security-checklist) — verifiable security checklists with testable controls.
- [NaaB Smurf](https://github.com/NaaBTech/naab-smurf) — explainable Dota 2 draft workbench.

---

Part of [NaaB Tech](https://github.com/NaaBTech).
