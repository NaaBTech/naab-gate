# Security limitations — read this before relying on NaaB Gate

NaaB Gate (Apache `.htaccess` edition) is a **request-shape filter**. It blocks known-bad URL,
query-string and header patterns before PHP runs. It is not a full WAF, and this page is the
authoritative list of what it does **not** do. Product claims elsewhere must not exceed this page.

## What this edition cannot inspect

- **Request bodies.** POST data, file uploads, JSON/XML payloads are invisible to
  `mod_rewrite` in `.htaccess` context. A SQLi/XSS payload in a POST body, a multipart
  upload, or a REST JSON body passes this layer untouched (verified by fixture: a POST body
  containing `<script>` returns 200 by design). Body protection requires ModSecurity +
  OWASP CRS (see optional, non-bundled integration guidance in
  [advanced-protection.md](advanced-protection.md)), a PHP companion, or the application itself.
  For the exact field-by-field inspection matrix (URI, query string, method, headers,
  cookies, POST body, JSON, XML, multipart, uploads), see
  [advanced-protection.md](advanced-protection.md).
- **Anything the application decodes twice.** Signatures match the URL as Apache presents it.
  Novel encodings, case tricks beyond `[NC]`, or application-level re-decoding can evade a
  given pattern. Coverage is specific-pattern based, not semantic.
- **Cookie/referer/user-agent payloads.** Core inspects the cookie header only
  for NUL/CRLF (NG-025). A separate **opt-in, limited** cookie module
  (NG-104–NG-106, off by default) adds narrow script/event-handler, SQLi and
  traversal/stream-wrapper signatures for `Cookie`; it is not core and must be
  staging/monitor tested first because session/token and preference cookies
  are false-positive-prone. Referer/User-Agent payloads remain optional bots
  scope (NG-101–NG-103).
- **Bounded signature windows.** NG-009/NG-027 handler matching is bounded to
  a 192-char window, SQL comment separators to 1000/200 chars, and NG-006
  quoted operands to 64 chars (PCRE2 compiled-size and ReDoS limits).
  Padding beyond those bounds, attribute-context XSS without `<`
  (`" onfocus="alert(1)" autofocus="`), and quote-split shell command names
  (`wh''oami`, `who\ami`) are known residual gaps.
- **Semantics.** No anomaly scoring, no rate limiting, no brute-force or credential-stuffing
  defence, no DDoS mitigation, no bot fingerprinting beyond the optional UA list. A slow,
  well-formed attack with a clean URL is not slowed down at all.

## Platform behaviors that bound the rules (verified on Apache 2.4.72)

- **TRACE cannot be blocked from `.htaccess`.** Apache core answers TRACE before per-directory
  rewrite runs. NG-026 therefore covers **TRACK only**; TRACE needs server-level
  `TraceEnable off` (see advanced.md). CONNECT is likewise not claimed by NG-026: Apache
  core rejects authority-form CONNECT requests with 400 before rewrite on the tested
  builds (2.4.68/2.4.72), so the rule does not assert CONNECT enforcement — core behavior
  varies by request form and version and is documented here, not in the rule.
- **Encoded traversal (`%2e%2e%2f`) is normalized/rejected by core before rewrite.**
  NG-016 instead matches the spellings that actually reach the rewrite phase (literal,
  double-encoded, overlong) against the raw request line.
- **`SetEnv` exclusions do not work** for per-dir rewrite guards (fixup timing). Use E-flag
  capture (configuration.md).
- Length rules (NG-015/NG-024, 8192 chars) only fire when the server's `LimitRequestLine`
  is raised above the default 8190; otherwise Apache itself answers 414 first. Either way
  the request does not reach the application.

## What it does not protect against

- Vulnerabilities in your application whose exploit URLs look legitimate (the majority of
  real breaches: broken access control, insecure deserialization, SSRF with clean URLs,
  stored XSS submitted via POST).
- "All SQL injection / all XSS / all RCE" — no signature firewall can promise this, and
  NaaB Gate does not.
- Attacks arriving over channels the origin trusts (e.g. a reverse proxy that strips the
  original URL) — deploy where Apache sees the real request line.
- Zero-day exploit shapes that match no implemented pattern. Rule coverage grows by
  registry releases, not in real time.

## False positives

Zero false positives are **not** claimed. Known collision classes are documented per rule in
`docs/en/rule-reference.md` and the registry (search endpoints containing attack vocabulary,
tools passing documented strings in GET, intentional public downloads named like backups).
The mitigation is narrow, scoped exclusions — never disabling core categories or admin areas.
NG-030 in particular matches pipe/semicolon lists whose item is a command word
(`dog|cat`, `sort|head`, `;env`, `|find`, `;echo …`, `fields=name|id`,
`columns=name;id`): its command list includes everyday words (env, echo, find,
head, tail, ps, dig, eval, exec, sort, type, dir, net), so such filter values and
shell-snippet search text are a known false-positive class. Scope-exclude NG-030
on the specific endpoint only. NG-006 likewise matches math-search text such as
`and 1=1`; there is no safe narrowing, so scope-exclude the search path.

## Appropriate use

Layer NaaB Gate as: Apache patching + TLS + this filter + application security (parameterized
queries, output encoding, authentication controls) + monitoring. For body-aware inspection,
add ModSecurity with the OWASP Core Rule Set at server level (advanced.md) — the two are
complementary, and NaaB Gate makes no CRS-compatibility claim.
