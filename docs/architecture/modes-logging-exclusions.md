# ADR — Execution Modes, Structured Logging, and Nginx Exclusions

| Field | Value |
|---|---|
| Status | Accepted (merged via PR #22; hardened in `1.1.1`/`1.1.2`) |
| Context | v1.0.0 shipped blocking-only rules with no runtime mode toggle, minimal Apache log env attribution, and manual comment-out exclusions in Nginx. |

## Decisions

1. **Unified single-enforcement-gate design for modes (`blocking` / `monitor` / `disabled`):**
   - Individual rules record metadata (`rule_id`, `severity`, `confidence`, `category`) ONLY when `NAAB_GATE_RULE` / `$naab_rule` is still empty (first-match-wins), and **never** emit `[F]` / `return 403` directly.
   - A single enforcement gate at the end of the generated block checks the normalized mode:
     - `disabled` (or legacy `NAAB_GATE_DISABLE=1`): skip rules, set `decision=disabled`.
     - `monitor`: set `decision=would_block`, allow request to proceed, never blocked by later rules or optional bots module.
     - `blocking` (default, including unset/empty/invalid typo): set `decision=blocked` and return `HTTP 403`.
   - **Precedence:** `disabled` > per-rule exclusion > `monitor` / `blocking`.

2. **Structured JSON logging with strict redaction:**
   - Companion snippets (`rules/apache/logging.conf`, `rules/nginx/logging.conf`) emit JSONL events containing metadata, path (without query string), method, status, mode, decision, and peer IP (`%a` / `$remote_addr`).
   - Query strings, `Cookie`, `Authorization`, and POST bodies are deliberately excluded.
   - `X-Forwarded-For` is never blindly trusted; trusted-proxy snippets are commented opt-ins (`mod_remoteip` / `ngx_http_realip_module`).
   - Apache's `.htaccess` limitation (`LogFormat`/`CustomLog` forbidden in `.htaccess`) is documented explicitly.

3. **Declarative, user-managed Nginx exclusions (`config/nginx/exclusions.json`):**
   - Compiled deterministically by `scripts/nginx_exclusions.py` (invoked by `scripts/build.py`) into `dist/nginx/naab-gate-exclusions-maps.conf` using `map "$server_name|$request_method|$uri"` (config-controlled first `server_name`, never the attacker-controlled Host header).
   - Strict schema validation rejects unknown rule IDs, missing reasons, invalid hostnames/methods, `..`, and config-injection characters.
   - Users never hand-edit generated rule files; exclusions survive regeneration.

4. **Safe automated Nginx installer (`scripts/install_nginx.py`):**
   - Mirrors `scripts/install.py` safety principles: dry-run default, brace/comment/quote-aware block parser, strict marker state machine, BOM/mixed-EOL refusal, timestamped backups, atomic writes, automatic rollback on `nginx -t` failure, explicit `install_nginx.py --reload`.

## Trade-offs

- Nginx upgrades from `1.0.0` require adding two new `http {}` includes (`naab-gate-mode.conf`, `naab-gate-exclusions-maps.conf`). Using `scripts/install_nginx.py` handles this automatically; manual installers are documented in `docs/en/nginx.md`.
- Apache `LogFormat` escapes control bytes as `\xHH` rather than strict JSON `\u00HH`; Nginx's native `escape=json` emits strict RFC 8259 JSON.
