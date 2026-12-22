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

Every matching rule sets structured environment variables: `NAAB_GATE_RULE`,
`NAAB_GATE_SEVERITY`, `NAAB_GATE_CONFIDENCE`, `NAAB_GATE_CATEGORY`, `NAAB_GATE_MODE`,
and `NAAB_GATE_DECISION` (`blocked` or `would_block`). Use the ready-made server/VirtualHost
template in `dist/apache/naab-gate-logging.conf` (or a minimal custom format — server
config only, cannot be done from `.htaccess`):

```apache
# In the VirtualHost / server context:
LogFormat "%h %t \"%m %U%q\" %>s %{NAAB_GATE_RULE}e" naabgate
CustomLog logs/naabgate-access.log naabgate
```

For structured JSON logging without query strings (`%U` instead of `%U%q`), privacy
redaction, trusted-proxy notes (`mod_remoteip` / `set_real_ip_from`), and Apache `\xHH`
control-byte escaping nuances, see [modes-and-logging.md](modes-and-logging.md).
The Nginx equivalent is `dist/nginx/naab-gate-logging.conf` (`escape=json`).

## What is deliberately not logged

Passwords, `Authorization` headers, full `Cookie` headers, session tokens, and POST bodies
are never read by this edition, hence never logged by it. Keep it that way in any custom
log format you add (do not add `%{Cookie}i` or body logging for firewall purposes).

## Monitor (detection-only) mode and safe diagnostics

NaaB Gate supports `monitor` mode (`NAAB_GATE_MODE:monitor` on Apache, `$naab_gate_mode`
on Nginx) which evaluates rules, sets attribution markers with decision `would_block`, and
allows requests to proceed without blocking. In `.htaccess`-only shared hosting, detection
markers are still emitted internally, but structured log *collection* requires server/VHost
`CustomLog` access (see [modes-and-logging.md](modes-and-logging.md)).

Recommended diagnostic workflow:

1. Switch to `monitor` mode (or use the emergency disable switch to confirm NaaB Gate is the cause).
2. Inspect structured JSON logs (`dist/apache/naab-gate-logging.conf` or `dist/nginx/naab-gate-logging.conf`).
3. Add narrow, scoped per-rule exclusions (`configuration.md` for Apache, `config/nginx/exclusions.json` for Nginx).
4. Re-enable `blocking` mode and re-test.
