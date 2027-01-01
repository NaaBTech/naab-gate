# LiteSpeed Enterprise / OpenLiteSpeed Investigation

> **Historical snapshot — superseded.** Numbers and architecture in this document
> predate the current tree (execution modes, Nginx exclusions/installer, NG-030).
> See `docs/roadmap/DEVELOPMENT-STATUS.md` and `CHANGELOG.md` [1.1.2] for current state.


| Item | Detail |
|---|---|
| Date | 2026-12-18 |
| Verdict | **EXPERIMENTAL / UNVERIFIED — staging trial only; do not claim support.** Apache HTTP Server 2.4 remains the only confirmed supported platform. |
| Test environment | None available: no LiteSpeed/OpenLiteSpeed binary in the local environment, and per task constraints no Docker was introduced as a prerequisite. No compatibility claim below is backed by a live server test. |

## What official documentation establishes (verified)

- **OpenLiteSpeed** documents a Rewrite configuration with `Enable Rewrite = Yes` and
  `Auto Load from .htaccess = yes` (Basic Configuration guide,
  <https://docs.openlitespeed.org/configuration/htaccess/>). I.e. OLS can load Apache-style
  rewrite rules from `.htaccess` at the virtual-host level. This proves the *mechanism
  exists*; it does not prove NaaB Gate's specific rules behave identically.
- Equivalent LiteSpeed Enterprise documentation pages could not be retrieved in this
  environment (current docs paths returned 404 through the available fetchers). LSWS
  behavior is therefore not even documentation-verified here beyond the shared
  LiteSpeed-family `.htaccess` rewrite loader concept in the OLS guide.

## Why auto-loading is not compatibility

NaaB Gate depends on Apache-specific semantics that a rewrite *loader* alone does not
guarantee:

| Behavior NaaB Gate relies on | Risk under LiteSpeed/OLS |
|---|---|
| `%{THE_REQUEST}`, `%{REQUEST_URI}`, `%{QUERY_STRING}` contents after each server's normalization/decoding (verified painstakingly on Apache: `%3E` decoding, dot-segment normalization, path-only `REQUEST_URI`) | LiteSpeed normalizes/decodes differently; rules anchored to Apache's exact vantage points (NG-016/017/028/029) may under- or over-match. |
| `E=NAAB_GATE_RULE:…` env attribution + `%{ENV:…}` guards fed by E-flag capture | Env propagation and rewrite-phase timing differ outside Apache's per-dir fixup model. |
| `RewriteCond` with `ENV` lookups, `[F]` responses, per-directory loop-backs on internal redirects | Loop/back-reference (`%1` etc.) and redirect semantics differ; `[F]` handling per-directory needs verification. |
| Hardening module: `<FilesMatch>` + `<RequireAll>`/authz, `Options`, `Header` (mod_headers), `expr=` conditions | Directive support is partial/configuration-dependent on LiteSpeed (Options/Header handling is LiteSpeed-config, not `.htaccess`-term-for-term). |
| `SetEnvIfExpr`-style server-config tier (Advanced docs) | Apache-only syntax; no LiteSpeed equivalent claimed. |

## What would be required to verify (future work)

1. A disposable OpenLiteSpeed (and separately LiteSpeed Enterprise trial) instance.
2. Run the *existing* integration suite against it (the runner already accepts any
   Apache binary path; LiteSpeed would need an adapter for server management).
3. Probe the same normalization facts as on Apache: encoded traversal/`%3E`/backslash
   visibility per variable, `THE_REQUEST` contents, E-flag env timing, `[F]` behavior,
   internal-redirect re-evaluation.
4. WordPress-on-LiteSpeed smoke flows (permalinks, REST, uploads).
5. Only then document supported/unsupported rules per platform, in this file and in
   `docs/en/installation.md` compatibility requirements.

## Conclusion

LiteSpeed Enterprise and OpenLiteSpeed are **experimental / explicitly unverified** for NaaB Gate: the Apache `.htaccess` core may be tried on a disposable staging instance, but that is not support.
The OLS documentation shows `.htaccess` rewrite auto-loading exists, which makes a future
port plausible, but until the test suite runs green on a real LiteSpeed-family server,
the only supported platform remains **Apache HTTP Server 2.4 with `mod_rewrite`**.
