# Inspection Boundaries and Optional Advanced Protection

NaaB Gate Core is intentionally a **lightweight request-shape filter** with zero mandatory PHP, database, or C-module dependencies.

## 1. Exact inspection boundary matrix

| Request surface | Apache `.htaccess` Core | Nginx `map`+server Core | Optional ModSecurity + OWASP CRS |
|---|---|---|---|
| Request URI path | Yes (`REQUEST_URI` / `THE_REQUEST` / rule path) | Yes (`$request_uri` / `$uri`) | Yes |
| Query string | Yes (`QUERY_STRING`) | Yes (`$args`) | Yes |
| HTTP method | Yes (`REQUEST_METHOD`, e.g. `TRACK`; `TRACE`/`CONNECT` are core-handled) | Yes (`$request_method`) | Yes |
| Selected headers (`Cookie`, optional `User-Agent`/`Referer`) | **Partial:** cookie NUL/CRLF in core (NG-025); limited cookie payloads only in opt-in NG-104…106; UA/referer signatures only in optional bots module | **Partial:** same scope as Apache core | Yes (all headers) |
| Request body (raw POST) | **No** | **No** | Yes |
| JSON payload | **No** | **No** | Yes |
| XML payload | **No** | **No** | Yes |
| Multipart / form-data | **No** | **No** | Yes |
| Uploaded file contents | **No** | **No** | Yes (plus AV scanning if integrated) |

Neither Apache `.htaccess` `mod_rewrite` nor ordinary Nginx `map`/`if` rules can inspect arbitrary POST bodies. Do not rely on NaaB Gate Core alone where body/JSON/upload WAF inspection is required.

## 2. Keeping Core separate from Advanced Protection

- **NaaB Gate Core:** lightweight URL/query/header filtering, registry-driven rules, execution modes (`blocking`/`monitor`/`disabled`), scoped exclusions, structured event markers/logging.
- **Optional Advanced Protection (external, NOT bundled or installed automatically):** ModSecurity v2 (Apache) or ModSecurity v3 / libmodsecurity (Nginx) with the **OWASP Core Rule Set (CRS)** for body, JSON, XML, multipart, anomaly-scoring, and deeper protocol inspection.

NaaB Gate does **not** duplicate ModSecurity/CRS, does **not** claim CRS compatibility, and does **not** add PHP middleware as a mandatory dependency.

## 3. Integration guidance (theoretical — not tested in NaaB Gate CI)

> **Status:** Integration snippets below are documented architectural guidance only. ModSecurity/CRS is **not** installed or executed in NaaB Gate's automated CI suite.

### Apache 2.4 + `libapache2-mod-security2` + OWASP CRS

- **Prerequisites:** root/server-config access, `mod_security2`, OWASP CRS installed separately (e.g. Debian/Ubuntu `modsecurity-crs` or official CRS release).
- **Recommended layering:** start CRS in `SecRuleEngine DetectionOnly`, tune false positives first, then switch to `On`. Keep NaaB Gate Core's `NAAB_GATE_RULE` log separate from ModSecurity's `SecAuditLog` for unambiguous attribution.
- **Conflict/FP handling:** if a request is blocked by both layers, disable the redundant or overly broad rule in the appropriate layer (never disable all of NaaB Gate or CRS globally as a permanent fix).
- **Rollback:** set `SecRuleEngine Off` (or remove the ModSecurity include) and reload Apache; NaaB Gate Core continues operating independently.

### Nginx + ModSecurity v3 (`ngx_http_modsecurity_module`) + OWASP CRS

- **Prerequisites:** Nginx compiled with or loading the dynamic `ngx_http_modsecurity_module`, `libmodsecurity3`, and OWASP CRS.
- **Configuration shape:**

```nginx
# Inside http {} / server {} (illustrative only — validate with nginx -t):
# modsecurity on;
# modsecurity_rules_file /etc/nginx/modsec/main.conf;
```

- **Interaction:** NaaB Gate's rewrite-phase `if`/`return 403` blocks obvious URL/query/header probes cheaply before ModSecurity's heavier body inspection runs. In NaaB Gate Monitor Mode, requests pass through to ModSecurity for body-layer enforcement.
- **Testing & rollback:** verify legitimate form/JSON/upload flows in `DetectionOnly`, then monitor both `naabgate-security.jsonl` and ModSecurity audit logs. Remove `modsecurity on;` and run `nginx -t && nginx -s reload` to roll back.
