# Troubleshooting

Work top-down: proving the firewall is/isn't the cause comes before tuning it.

## Step 0 — Is it NaaB Gate at all?

Add the emergency off-switch before the block (configuration.md), reload, retry the failing
request. If it still fails, the cause is elsewhere (application, host rules, ModSecurity).
Remove the off-switch when done.

## HTTP 500 after installing

Usual causes, in order:

1. **`AllowOverride` too restrictive** (host-wide problem — every rule in the file would
   fail, not just NaaB Gate's). Ask the host, or place the block in server config instead.
2. **Hardening module merged blindly.** `Options -Indexes` needs `AllowOverride Options`;
   `Header` needs mod_headers permitted. Comment out the `Options` line first, then the
   `<IfModule mod_headers.c>` block, and re-test. The core block alone needs only rewrite.
3. **A directive from another snippet** (e.g. `ServerSignature` or `php_flag` pasted into
   `.htaccess` where they are invalid). Server-scope directives belong in server config —
   see advanced.md.
4. **Corrupted paste** (smart quotes from a word processor, or a pattern textarea that
   converted entities). Re-copy from `dist/apache/.htaccess` raw.

Check the Apache error log (`error.log` / hosting control panel) — it names the offending
directive and line.

## Legitimate request returns 403

1. Note the exact URL (including query string), method, and headers.
2. Identify the firing rule: temporarily enable the advanced log format if you have server
   access (logging.md), or bisect by excluding one candidate rule at a time with a scoped
   E-flag capture (configuration.md).
3. Check the rule's entry in rule-reference.md for its documented false-positive scenarios.
4. Apply the **narrowest** scoped exclusion that fixes the flow, then re-test both the
   legitimate flow and a nearby attack shape (exclusions must not open the whole rule).

Common legitimate collisions and their intended handling:

| Symptom | Likely rule | Intended fix |
|---|---|---|
| Search for the phrase "union select" blocked | NG-003 | Scope-exclude NG-003 on the search endpoint only |
| DB admin tool (phpMyAdmin exports via GET) blocked | NG-005 | Scope-exclude on the admin tool path; better: move dumps out of web root |
| Public `backup.zip` download blocked | NG-021 | Rename file (avoid backup/dump/database naming) or scope-exclude that path |
| Docs URL literally containing `/bin/bash/` blocked | NG-028 | Rename slug or scope-exclude the docs tree |
| Security-research site search snippets (`eval(`) blocked | NG-011 | Scope-exclude the search endpoint |

## Firewall not blocking anything

- Confirm the block is in the `.htaccess` Apache actually reads (site root vs subdir;
  a stray `AllowOverride None` on the directory disables all `.htaccess`).
- Confirm `mod_rewrite` is loaded (host dependent; block is inert without it).
- Try the verification URLs in installation.md. `.htaccess` changes need no restart.
- Behind a CDN/proxy: rules still apply at the origin, but test with the origin hostname
  if the CDN normalizes URLs at the edge.

## Error log shows `AH00670` / everything looks blocked

`AH00670: cannot allow RewriteRule from ...` (or similar) means the effective directory
`Options` has **both** `FollowSymLinks` and `SymLinksIfOwnerMatch` off, so Apache forbids
per-directory `RewriteRule` execution entirely. This is a host configuration prerequisite
(installation.md), not a NaaB Gate rule firing. Ask your host to enable one of the two
options for your directory (most shared hosts already do); do not paste
`Options +FollowSymLinks` into the product block blindly — policy varies by host.

## TRACE still returns 200

Expected on Apache: core answers TRACE before `.htaccess` (limitations.md). Set
`TraceEnable off` at server level (advanced.md); no `.htaccess` rule can do it. NG-026
blocks TRACK only — CONNECT is rejected by Apache core (400) before rewrite on tested
builds and is not claimed as rule enforcement.

## Conflicts with other `.htaccess` content

- WordPress permalinks: NaaB Gate's `[F]` rules run first (block placed before), legitimate
  pretty URLs are unaffected — tested shapes in wordpress.md.
- Cache/security plugins that generate their own blocks: keep exactly one signature
  firewall. Remove the other block when testing attribution.
- A second `RewriteEngine On` later in the file is harmless.
