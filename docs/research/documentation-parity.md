# Documentation Parity (English / Persian)

| Item | Detail |
|---|---|
| Date | 2026-12-18 |
| Scope | `docs/en/*` (11 pages) vs `docs/fa/*`, plus root README/CHANGELOG and research docs |
| Method | Page-by-page inventory against the live file tree; stale-version/count sweep; relative-link check (re-run at rc.2 PR preparation, 0 broken) |

## Coverage matrix

| Topic | English | Persian | Parity notes |
|---|---|---|---|
| Overview / project status | `README.md` | `docs/fa/README.md` | Consistent (rc.2, suite counts, limitations pointer). |
| Installation | `docs/en/installation.md` | `docs/fa/installation.md` | Full/faithful. Includes FollowSymLinks + BOM prerequisites in both. |
| Configuration & exclusions | `docs/en/configuration.md` | `docs/fa/configuration.md` | E-flag mechanism (not SetEnv) consistent in both. |
| Rule reference | `docs/en/rule-reference.md` (generated table) | `docs/fa/rule-reference.md` (summary table) | **Partial by design:** Persian is a faithful summary table; full per-rule rationale/examples live in the registry + English page. IDs/targets/severities identical. |
| Hardening & headers | `docs/en/hardening-and-headers.md` | `docs/fa/hardening.md` | Faithful summary; CSP tuning steps abbreviated (English canonical). HSTS host-only default consistent. |
| WordPress integration | `docs/en/wordpress.md` | `docs/fa/wordpress.md` | Consistent incl. staging results summary (WP 7.2 / WC 11.4.1, 56 flows, zero confirmed false positives) and untested categories. |
| Logging | `docs/en/logging.md` | `docs/fa/logging.md` | Faithful summary (LogFormat snippet identical). |
| Performance | `docs/en/performance.md` | `docs/fa/performance.md` | Same snapshot numbers and caveats; English canonical for methodology. |
| Troubleshooting | `docs/en/troubleshooting.md` | `docs/fa/troubleshooting.md` | Faithful (incl. AH00670). |
| Updating & removal | `docs/en/updating-and-removal.md` | `docs/fa/updating-and-removal.md` | Faithful summary. |
| Security limitations | `docs/en/limitations.md` | `docs/fa/limitations.md` | Full parity on load-bearing statements (body non-inspection, TRACE/CONNECT, SetEnv). |
| Compatibility / platforms | `docs/en/installation.md` (requirements) + research | `docs/fa/compatibility.md` | Persian matrix incl. LiteSpeed unverified status; English platform statement lives in installation + ADR + research. |
| Advanced (server config) | `docs/en/advanced.md` | — (linked from fa/README as English detail) | **Gap accepted:** reference-only tier; Persian readers are pointed to the English page. No unsupported features described in Persian. |
| Research (competitive, WP/WC, FP, LiteSpeed, parity) | `docs/research/*` | — | Research corpus is English-only by design (evidence record). |
| Architecture (ADR) | `docs/architecture/*` | — | English-only (decision record). |

## Stale-content sweep (this pass)

- Version strings: rc.1 references in current-facing EN docs aligned to rc.2
  (advanced.md, logging.md, ADR status carried forward). Remaining rc.1 mentions are
  historical (CHANGELOG rc.1 section, test-fixture sample versions in unit tests).
- Test counts: 258 integration checks / 17 unit tests consistent in README, CHANGELOG,
  ADR, fa README/compatibility.
- Release status: root README, CHANGELOG rc.2 entry, `docs/en/wordpress.md`, ADR platform
  row, and fa README all reflect the completed Linux CI run (50260768990), the completed
  WordPress/WooCommerce staging validation, and the still-outstanding production-like
  soak. Historical rc.1 CHANGELOG entries were left untouched.
- NG-026 described as TRACK-only everywhere (en/fa/research/README); CONNECT/TRACE are
  documented as core server behavior, not rule enforcement.
- HSTS described as host-only default in en/fa hardening docs (matches shipped directive).
- No Persian page describes LiteSpeed support, POST-body inspection, detection-only mode,
  or SetEnv exclusions — all correctly absent/negated.

## Conclusion

Persian documentation now covers every user-facing topic at summary fidelity, with the
English pages remaining canonical for long-form detail (rule rationale, CSP tuning,
advanced server config, research evidence). Parity is **sufficient for an rc.2
announcement** with the two accepted gaps above (advanced tier EN-only; research/ADR
EN-only). Full word-for-word translation remains a 1.0 non-blocker polish item, already
listed in CHANGELOG.
