# NaaB Gate

**NaaB Gate – Lightweight Web Request Firewall** — an independent security product by **NaaB Tech**.

> Stop malicious requests before they reach your application.

NaaB Gate blocks suspicious HTTP requests at the Apache web-server level, before PHP or your
application runs. No database, no PHP runtime, no root access — a ~10 KB core `.htaccess`
block generated from a tested rule registry. Built for personal and business websites,
WordPress, PHP applications, shared hosting, and VPS/dedicated servers.

**Status:** `0.1.0-rc.2` release candidate (**untagged and unpublished pending owner
approval**). Verified results: build consistency **PASS**; unit tests **27/27**; Apache
integration **258/258** (Apache 2.4.72 locally and Apache 2.4.68 on Linux); Linux GitHub
Actions **successful** for this candidate (compatibility/documentation work is on the
`qa/0.1.0-rc.2-compatibility` branch). WordPress 7.2 and WooCommerce 11.4.1 staging
validation is complete (see [docs/en/wordpress.md](docs/en/wordpress.md)) — distinct from
the still-outstanding long-duration production-like false-positive soak. Remaining work
for 1.0.0 is listed in [CHANGELOG.md](CHANGELOG.md) — notably that production-like soak,
browser-driven Gutenberg editing and plugin/theme ZIP installation/update transactions
(untested), and LiteSpeed/OpenLiteSpeed verification, which remain **unverified** today.

## Quick start

```bash
# Backup your .htaccess first!
python scripts/install.py install --target /path/to/site/.htaccess       # dry-run plan
python scripts/install.py install --target /path/to/site/.htaccess --yes # apply (auto-backup)

curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/                                  # 200
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"      # 403
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/.env                               # 403
```

**Simplest path (no shell needed):** back up `.htaccess`, paste the whole
`dist/apache/.htaccess` at the top of your site's `.htaccess`, done — ignore all
`.optional` files. Full beginner walkthrough (EN/FA):
[docs/en/simple-guide.md](docs/en/simple-guide.md) ·
[docs/fa/simple-guide.md](docs/fa/simple-guide.md)

Manual install, updating, and rollback: [docs/en/installation.md](docs/en/installation.md).

## What it does / does not do

- **Does:** 29 conservative, corpus-tested rules against query-string SQLi/XSS/code-injection
  shapes, traversal (incl. double-encoded), sensitive-file access (`.env`, VCS metadata,
  dumps, config), malformed/oversized requests, cookie CRLF/NUL, TRACK method —
  each with a stable ID (`NG-001`…), severity/confidence metadata, per-rule exclusions, and
  an emergency off-switch.
- **Does not:** inspect POST bodies/uploads/JSON (impossible in `.htaccess` mod_rewrite),
  score anomalies, rate-limit, or replace ModSecurity/CRS. Full, honest list:
  [docs/en/limitations.md](docs/en/limitations.md). **Read it before relying on NaaB Gate.**

## Performance snapshot

Same-machine, real Apache 2.4.72, static fixture site, loopback (full methodology in
[docs/en/performance.md](docs/en/performance.md)): **≈ +0.5 ms per legitimate request**
(sequential mean 0.756 ms → 1.285 ms). On a typical PHP application that is a fraction of a
percent; reproduced by `python tests/performance/bench.py`.

## Documentation

| Topic | English | فارسی |
|---|---|---|
| Simple guide (start here) | [docs/en/simple-guide.md](docs/en/simple-guide.md) | [docs/fa/simple-guide.md](docs/fa/simple-guide.md) |
| Installation | [docs/en/installation.md](docs/en/installation.md) | [docs/fa/installation.md](docs/fa/installation.md) |
| Configuration & exclusions | [docs/en/configuration.md](docs/en/configuration.md) | [docs/fa/configuration.md](docs/fa/configuration.md) |
| Limitations | [docs/en/limitations.md](docs/en/limitations.md) | [docs/fa/limitations.md](docs/fa/limitations.md) |
| Troubleshooting | [docs/en/troubleshooting.md](docs/en/troubleshooting.md) | [docs/fa/troubleshooting.md](docs/fa/troubleshooting.md) |
| Rule reference | [docs/en/rule-reference.md](docs/en/rule-reference.md) | [docs/fa/rule-reference.md](docs/fa/rule-reference.md) |
| Logging | [docs/en/logging.md](docs/en/logging.md) | [docs/fa/logging.md](docs/fa/logging.md) |
| Performance | [docs/en/performance.md](docs/en/performance.md) | [docs/fa/performance.md](docs/fa/performance.md) |
| WordPress | [docs/en/wordpress.md](docs/en/wordpress.md) | [docs/fa/wordpress.md](docs/fa/wordpress.md) |
| Hardening & headers | [docs/en/hardening-and-headers.md](docs/en/hardening-and-headers.md) | [docs/fa/hardening.md](docs/fa/hardening.md) |
| Advanced (server config) | [docs/en/advanced.md](docs/en/advanced.md) | — |
| Nginx edition | [docs/en/nginx.md](docs/en/nginx.md) | [docs/fa/nginx.md](docs/fa/nginx.md) |
| Updating & removal | [docs/en/updating-and-removal.md](docs/en/updating-and-removal.md) | [docs/fa/updating-and-removal.md](docs/fa/updating-and-removal.md) |
| Research & architecture | [docs/research/competitive-analysis.md](docs/research/competitive-analysis.md) · [ADR](docs/architecture/architecture-decision-record.md) | — |

## Development

```bash
python scripts/build.py                 # validate registry + regenerate dist/
python scripts/build.py --check         # CI gate: dist must match registry
python -m unittest discover -s tests/unit
python tests/integration/run_apache_tests.py --binary /path/to/httpd   # real Apache required
```

Rule changes are registry-first: edit `rules/registry/rules.json` (metadata + positive/
negative examples), run the build, then the Apache integration suite. A rule that blocks
more attacks but breaks legitimate traffic is a regression, not an improvement.

## License

AGPL-3.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). NaaB Gate is an independent
implementation informed by research into prior art (8G/nG family, BBQ, Deny All, htpw,
ModSecurity/CRS, SamWaf) — see `docs/research/competitive-analysis.md` for provenance and
licence decisions. No upstream ruleset, code, or documentation was incorporated.
