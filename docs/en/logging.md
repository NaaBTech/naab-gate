# Logging and diagnostics

## What you get with `.htaccess` only (shared hosting)

- **Access log:** every blocked request appears as a normal log line with status `403`,
  timestamp, method and URL. There is no rule ID — the URL/request shape is your evidence.
  Beware: the query string in that line may contain user-supplied secrets if your app puts
  them in GET URLs; treat access logs as sensitive (you should already).
- **Error log:** rewrite denials do not log by default. With server access you can temporarily
  raise `LogLevel warn rewrite:trace3` to see per-rule application — this is extremely
  verbose; use it only for a short debugging window, never as permanent production logging.

## What you get with server access (recommended where possible)

Every core rule sets an environment variable on block:
`E=NAAB_GATE_RULE:NG-003`. Add a custom log format in the virtual host (server config —
this cannot be done from `.htaccess`):

```apache
# In the VirtualHost / server context:
LogFormat "%h %t \"%m %U%q\" %>s %{NAAB_GATE_RULE}e" naabgate
CustomLog logs/naabgate-access.log naabgate
```

Blocked lines then look like:

```text
203.0.113.7 [18/Dec/2026:10:24:31 +0000] "GET /?id=1%20UNION%20SELECT%201" 403 NG-003
```

That gives you timestamp, rule ID, method, path+query and status — enough to triage false
positives without logging anything sensitive. The standard access log should keep working
in parallel.

## What is deliberately not logged

Passwords, `Authorization` headers, full `Cookie` headers, session tokens, and POST bodies
are never read by this edition, hence never logged by it. Keep it that way in any custom
log format you add (do not add `%{Cookie}i` or body logging for firewall purposes).

## Safe diagnostic mode

There is no built-in "detection-only" mode in `.htaccess` mod_rewrite: a rule either
forbids or it doesn't. The safe diagnostic workflow is:

1. E-flag **global disable** (configuration.md) to confirm/refute NaaB Gate as the cause.
2. Per-rule scoped exclusions to bisect which rule fires on the legitimate flow.
3. Advanced log format (above) to watch real traffic for a day before/after tuning.

(Permanent detection-only evaluation belongs to the future Advanced/server-config edition,
where SetEnvIf-based detection can log without denying; it is not shipped in 0.1.0-rc.2.)
