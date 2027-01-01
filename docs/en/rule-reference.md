# Rule reference

Generated from `rules/registry/rules.json` (registry 1.1.2, reviewed 2026-12-28).
Severity/confidence describe the signature, not your overall security. Every rule below is opt-out individually (see configuration.md).

## Core rules (30, default enabled)

| ID | Rule | Target | Sev/Conf |
|---|---|---|---|
| NG-001 | Null byte or CRLF header-injection sequence in query string | QUERY_STRING | high/high |
| NG-002 | Path traversal sequence in query string | QUERY_STRING | high/medium |
| NG-003 | UNION SELECT in query string | QUERY_STRING | high/high |
| NG-004 | SQL time-based delay functions in query string | QUERY_STRING | high/high |
| NG-005 | SQL schema and file-exfiltration references in query string | QUERY_STRING | high/high |
| NG-006 | Boolean tautology injection in query string | QUERY_STRING | high/medium |
| NG-007 | Script tag in query string | QUERY_STRING | high/high |
| NG-008 | javascript: scheme in query string | QUERY_STRING | medium/medium |
| NG-009 | HTML event-handler injection in query string | QUERY_STRING | high/medium |
| NG-010 | Superglobal access probe in query string | QUERY_STRING | high/high |
| NG-011 | Server code-execution function call in query string | QUERY_STRING | high/medium |
| NG-012 | PHP filter / expect stream-wrapper probe in query string | QUERY_STRING | high/medium |
| NG-013 | Sensitive system files referenced in query string | QUERY_STRING | high/high |
| NG-014 | Overlong UTF-8 / legacy %u encoding in query string | QUERY_STRING | medium/medium |
| NG-015 | Oversized query string | QUERY_STRING | medium/medium |
| NG-016 | Traversal spelling in raw request line | THE_REQUEST | high/high |
| NG-017 | Encoded angle brackets in request path | THE_REQUEST | medium/medium |
| NG-018 | Environment file access in request URI | REQUEST_URI | critical/high |
| NG-019 | Version-control and credential metadata access in request URI | REQUEST_URI | high/high |
| NG-020 | Apache configuration file access in request URI | REQUEST_URI | high/high |
| NG-021 | Database dump and backup file access in request URI | REQUEST_URI | high/medium |
| NG-022 | Server configuration file access in request URI | REQUEST_URI | high/medium |
| NG-023 | phpinfo probe in request URI | REQUEST_URI | medium/high |
| NG-024 | Oversized request URI | REQUEST_URI | medium/medium |
| NG-025 | Null byte or CRLF sequence in cookie header | HTTP_COOKIE | medium/medium |
| NG-026 | TRACK request method | REQUEST_METHOD | medium/high |
| NG-027 | Injection signatures in request URI path | REQUEST_URI | high/medium |
| NG-028 | System binary or passwd path in request URI | REQUEST_URI | high/high |
| NG-029 | Raw backslash in request path | THE_REQUEST | medium/medium |
| NG-030 | Shell command injection sequence in query string | QUERY_STRING | high/medium |

## Optional bots module (NG-101…103, off unless appended)

| ID | Rule | Target | Sev/Conf |
|---|---|---|---|
| NG-101 | Vulnerability-scanner user-agent signatures (OPTIONAL) | HTTP_USER_AGENT | low/medium |
| NG-102 | Null byte or CRLF sequence in user-agent (OPTIONAL) | HTTP_USER_AGENT | low/medium |
| NG-103 | Injection signatures in referrer (OPTIONAL) | HTTP_REFERER | low/low |

## Optional limited cookie module (NG-104…106, off unless appended/included)

| ID | Rule | Target | Sev/Conf |
|---|---|---|---|
| NG-104 | Script or event-handler payload in cookie header (OPTIONAL) | HTTP_COOKIE | medium/medium |
| NG-105 | SQL injection payload in cookie header (OPTIONAL) | HTTP_COOKIE | medium/medium |
| NG-106 | Traversal or stream-wrapper payload in cookie header (OPTIONAL) | HTTP_COOKIE | medium/low |

Enable only after staging/monitor review; session/token and preference cookies
are false-positive-prone. Never log full cookie values.

## Known false-positive scenarios (summary)

Full per-rule rationale, compatibility notes and positive/negative examples live in the registry (`rules/registry/rules.json`) and are exercised by `tests/integration/` against real Apache. Headlines:

- **Search endpoints**: literal attack vocabulary in queries (`union select`, `information_schema`, `eval(`, `$_GET`, `javascript:`) — scope-exclude the specific rule on the search path only.
- **Developer/security content**: articles and code viewers discussing these strings in GET parameters — same scoped handling.
- **Intentional public files**: downloads named like backups/dumps (NG-021), public `.conf` downloads (NG-022 unsigned), tutorial paths like `/bin/bash/…` (NG-028) — rename or scope-exclude the path.
- **Apps passing filesystem paths in GET** (NG-002) or raw HTML in GET (NG-007/009): fix the app parameter handling or scope-exclude.
- **Shell-shaped lists** (NG-030): pipe/semicolon lists whose item is a command word
  (`dog|cat`, `sort|head`, `;env`, `|find`, `;echo …`) and search text quoting shell
  snippets match by design — the command list includes everyday words (env, echo, find,
  head, tail, ps, dig, eval, exec). Scope-exclude NG-030 on that endpoint only.
- **Very large GET payloads** (SAML/OAuth signed URLs > 8 KB, NG-015/024): prefer POST; otherwise scope-exclude that endpoint.

Retired/never-shipped ideas are recorded in the research document (remote-host blocking, YAML blocking, curl blocking, broad character classes) with the reasons they were rejected.
