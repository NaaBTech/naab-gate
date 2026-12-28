# Contributing to NaaB Gate

This guide adds repository-specific rules on top of the NaaB Tech organization defaults
([CONTRIBUTING.md](https://github.com/NaaBTech/.github/blob/main/CONTRIBUTING.md)).
Participation is governed by the organization
[Code of Conduct](https://github.com/NaaBTech/.github/blob/main/CODE_OF_CONDUCT.md);
for usage questions see
[SUPPORT.md](https://github.com/NaaBTech/.github/blob/main/SUPPORT.md).

## Ground rules

- **Registry-first.** Rules live in `rules/registry/rules.json`. Never hand-edit
  `dist/apache/` or `dist/nginx/` rule blocks; run `python scripts/build.py` to regenerate.
- **Every rule carries evidence.** A new or changed rule needs: detection rationale,
  severity/confidence, compatibility notes, known false-positive scenarios, and at least
  one positive and one negative corpus example (registry) — plus, for core rules, an
  Apache integration fixture in `tests/fixtures/requests.json`.
- **Real-server testing is the gate.** Regex-only reasoning is not mergeable evidence.
  Run the integration suite against a real Apache 2.4 before proposing rule changes.
- **No copied rulesets.** Do not paste patterns, lists, or text from 8G/7G, BBQ, htpw,
  nG-SetEnvIf, CRS, or any other project (licences differ; see NOTICE and the research
  document). Write patterns independently from the attack class and your own corpus.
- **Narrow beats broad.** Prefer specific patterns with documented FP scenarios over
  larger keyword lists. A change that blocks more attacks *and* more legitimate traffic
  is a regression.

## Workflow

```bash
python scripts/build.py                    # validate + regenerate dist/
python -m unittest discover -s tests/unit  # registry/build/installer tests
python tests/integration/run_apache_tests.py --binary /path/to/httpd
python tests/integration/run_nginx_tests.py --binary /path/to/nginx   # if Nginx output changed
python scripts/package_release.py --build-and-verify                  # archive builds + verifies + installer round-trip
python tests/performance/bench.py --requests 400   # sanity: no cliff-edge regression
```

CI (`.github/workflows/ci.yml`) runs build-check, unit tests, documentation-link
validation, release-packaging validation, the real-Apache and real-Nginx integration
suites on Linux, and the benchmark as an artifact job. All required checks must pass.

## Patterns hygiene (learned the hard way — see limitations.md)

- No literal spaces or `#` in patterns (Apache config tokens).
- Word separators after `%20` need consumed-separator prefixes, not `\b`.
- Backslash as `\x5c`, never bare `\\` in the generated file.
- Check what survives Apache normalization (`QUERY_STRING` vs `REQUEST_URI` vs
  `THE_REQUEST`) with a probe before choosing a target.
- Exclusions are E-flag captures before the block; never `SetEnv`.

## Documentation

User-facing behavior changes need matching updates in `docs/en/` (and `docs/fa/` where
that page exists), the rule reference (regenerate from the registry), and CHANGELOG.md
under `[Unreleased]`.

## Reporting issues

False positives are bugs: include the exact request (method, URL, relevant headers —
redact secrets), the rule ID you identified, and what the application was doing.
Security vulnerabilities in NaaB Gate itself: see [SECURITY.md](SECURITY.md) (do not open a public issue).
