# NaaB Gate — Architecture Decision Record

> **Historical snapshot — superseded.** Numbers and architecture in this document
> predate the current tree (execution modes, Nginx exclusions/installer, NG-030).
> See `docs/roadmap/DEVELOPMENT-STATUS.md` and `CHANGELOG.md` [Unreleased] for current state.


| Field | Value |
|---|---|
| Status | Accepted for 0.1.0-rc.1; carried forward through 0.1.0-rc.2 to stable 1.0.0 |
| Date | 2026-12-18 |
| Basis | `docs/research/competitive-analysis.md` (primary-source research, same date) |

## 1. Decision summary

NaaB Gate 1.x originally selected **one runtime target: Apache HTTP Server 2.4 with `mod_rewrite` in
per-directory (`.htaccess`) context**, generated from a canonical JSON rule registry
(`rules/registry/rules.json`). *(The Nginx `map`+server edition was subsequently accepted and
implemented for 1.0.0 — see [nginx-edition.md](nginx-edition.md).)* Four Apache artifacts ship separately because they need different
`AllowOverride` permissions and carry different risk:

| Artifact | Contents | Default |
|---|---|---|
| `dist/apache/.htaccess` | Core request firewall (29 rules) | install this |
| `dist/apache/bots.htaccess.optional` | NG-101…103 scanner-UA / referrer friction rules | off (append only if wanted) |
| `dist/apache/hardening.htaccess.optional` | Files denies, `Options -Indexes`, security headers | off (append only if host allows) |
| `dist/apache/wordpress.htaccess.optional` | WordPress-specific hardening (readme, installer) | off (WordPress sites only) |

## 2. Options evaluated

### Option A — Apache `mod_rewrite` in `.htaccess` (SELECTED for the core edition)

Runs on shared hosting with no root, no PHP, no database — the product's primary audience.
Costs, verified empirically on Apache 2.4.72: per-directory rewrite cannot see the request
body; `SetEnv` exclusions apply at fixup (too late), so exclusions use mod_rewrite E-flag
capture instead; TRACE is answered by core before rewrite and cannot be rule-matched;
encoded dot-segments are normalized before rewrite. All four constraints are encoded in rule
placement (`THE_REQUEST` where raw spellings survive) and documented in
`docs/en/limitations.md` rather than papered over.

### Option B — Apache server configuration (`mod_setenvif` + `mod_authz_core`) (deferred: "Advanced")

The nG-SetEnvIf design (detect into an env var, deny with `Require not env`) is strictly
better where an administrator owns the server config: single authorization pass instead of
rewrite passes, natural rule-ID logging, and keys like `TraceEnable`/`ServerTokens` become
available. It is unusable by shared-hosting customers. **Decision:** documented as the
Advanced reference configuration (`docs/en/advanced.md`), shipped as *documentation*, not as
a tested distribution, until a server-config edition is implemented and tested separately.
No compatibility of the core `.htaccess` edition with this tier is claimed.

### Option C — Native Nginx edition (deferred in rc.1; **accepted for 1.0.0** — see [nginx-edition.md](nginx-edition.md))

Nginx has no `.htaccess`; a correct implementation needs `map` design with `pcre_jit`,
context-correct `include` placement, and its own normalization analysis (the nG-SetEnvIf
fork proves feasibility, not compatibility). Mechanically translating Apache regexes would
import Apache's normalization assumptions into a server with different ones. **Decision:**
roadmap only; the registry's `target` taxonomy (QUERY_STRING / THE_REQUEST / headers) is
kept engine-neutral so a future Nginx generator does not need a new rule model.

### Option D — PHP application-level companion (deferred)

BBQ proves the value (body inspection, WP filters, structured logging) and the cost (PHP
bootstrap per request, WordPress coupling). NaaB Gate's promise is "no PHP required", so a
PHP tier must remain optional and separate. **Decision:** not in 1.x core; the rule
registry's metadata (severity, exclusions, corpus) is designed to be portable to a future
PHP companion without redefining rules.

### Rejected: ModSecurity/CRS-compatible mode, reverse proxy, allowlist-by-default

- *ModSecurity mode:* would require the engine; claiming CRS compatibility without it would
  be false. We borrow CRS engineering practices (IDs, metadata, exclusions, corpus tests),
  nothing else.
- *Reverse proxy (SamWaf class):* a different operations product (you must run and patch a
  proxy). Out of scope for shared hosting.
- *Allowlist-by-default (Deny All class):* correct only with a complete site inventory;
  as a generic default it breaks unknown-but-legitimate endpoints. Reserved as a possible
  future WordPress-edition learning mode with the troubleshooting workflow Deny All uses.

## 3. Rule architecture

- **Canonical registry, generated distribution.** `rules/registry/rules.json` is the only
  hand-edited rule source. `scripts/build.py` validates (unique IDs, required metadata,
  pattern hygiene — no literal spaces/`#`, python-re smoke test with per-rule
  positive/negative examples) and generates the dist files. CI runs `build.py --check` so
  generated files can never drift from the registry.
- **One RewriteRule per rule** (not OR-chains): enables per-rule attribution
  (`E=NAAB_GATE_RULE:NG-0xx`), per-rule exclusion, and readable failure isolation. Cost is
  bounded: 29 rules, measured in `docs/en/performance.md`.
- **NG-027 is a RewriteRule-pattern rule** (matches the per-directory local path, which
  excludes the query string) so query-string and path instances of the same signature can
  be excluded independently. This is the one deliberate asymmetry in generation.
- **Two guard conditions per rule:** global off-switch + per-rule exclusion, both via
  `%{ENV:...}` fed by E-flag capture rules placed *before* the block. Verified mechanism on
  Apache 2.4.72; `SetEnv` is explicitly documented as non-working for this purpose.
- **Targets** are chosen by what survives Apache normalization (verified): `QUERY_STRING`
  (raw, reliable), `REQUEST_URI` (decoded/normalized in per-dir path where relevant),
  `THE_REQUEST` (raw line; required for literal/double-encoded traversal, backslash, and
  encoded angle brackets — REQUEST_URI normalization decodes `%3E` before conds run),
  `HTTP_COOKIE`, `HTTP_REFERER`/`HTTP_USER_AGENT` (optional module only, weak signals),
  `REQUEST_METHOD` (TRACK only; TRACE/CONNECT are core-answered/rejected before rewrite
  on tested builds and are deliberately not claimed as rule enforcement).

## 4. Environments

| Environment | Status |
|---|---|
| Apache 2.4.x, `mod_rewrite`, `.htaccess` enabled, `AllowOverride` permitting rewrite (typical shared hosting) | **Supported** (tested on 2.4.72 Win64 locally; Linux CI via `apache2`) |
| Apache in subdirectory (block in subdir `.htaccess`) | Supported (integration-tested) |
| WordPress on Apache (root or subdir) | Staging-validated (WordPress 7.2 + WooCommerce 11.4.1, 56 recorded flows, zero confirmed false positives; basic browser Gutenberg save, plugin/theme ZIP UI, and representative plugin categories smoke-tested; deep composition, settings-save, backup/scan completion, and production-like soak remain outstanding — see `docs/research/wordpress-woocommerce-compatibility.md`) |
| Nginx (generated `map`+server edition) | **Supported** (tested on Nginx 1.31.11 locally and Linux CI, 269 checks on current `main`; 238 at `v1.0.0` — see [nginx-edition.md](nginx-edition.md)) |
| LiteSpeed / OpenLiteSpeed | **Not claimed** — separate verification required (`mod_rewrite` emulation differs) |
| Caddy, IIS | Not supported (roadmap: independent implementations) |
| Apache < 2.4, `mod_rewrite` unavailable, `.htaccess` disabled | Not supported (core edition cannot load) |

## 5. Security limitations (normative)

The `.htaccess` edition inspects URL, query string and selected headers only. It does not
inspect POST bodies, files, or JSON payloads; provides no anomaly scoring, rate limiting,
or brute-force protection; and signature matching is evadable by encoding/casing mutations
that Apache passes through. It must be presented — and is presented in all docs — as a
filtering layer that stops known-bad request shapes before PHP, not as a WAF equivalent to
ModSecurity/CRS. Full list: `docs/en/limitations.md`.

## 6. Extension points (by design, not by promise)

1. New targets/editions from the same registry (Nginx generator, Advanced server-config).
2. Additional optional modules (bots variants, CMS profiles) as separate artifacts.
3. Installer (`scripts/install.py`) grows profile/module selection without changing the
   block format (markers are stable).
4. A future discovery mode can record would-be matches using the per-rule env attribution
   already emitted on every block.

## 7. Consequences

- Maintenance burden concentrates in the registry + corpus; every rule change re-runs unit
  validation and the Apache integration suite (288 checks at time of writing).
- Shared-hosting users get a paste/installer experience with a real rollback path.
- Server-admin users are pointed at the Advanced documentation instead of a half-supported
  second distribution — an intentional scope cut for 1.x.
