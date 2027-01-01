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

NaaB Gate supports `monitor` mode (`NAAB_GATE_MODE:monitor` on Apache, `$naab_mode`
on Nginx) which evaluates rules, sets attribution markers with decision `would_block`, and
allows requests to proceed without blocking. In `.htaccess`-only shared hosting, detection
markers are still emitted internally, but structured log *collection* requires server/VHost
`CustomLog` access (see [modes-and-logging.md](modes-and-logging.md)).

Recommended diagnostic workflow:

1. Switch to `monitor` mode (or use the emergency disable switch to confirm NaaB Gate is the cause).
2. Inspect structured JSON logs (`dist/apache/naab-gate-logging.conf` or `dist/nginx/naab-gate-logging.conf`).
3. Add narrow, scoped per-rule exclusions (`configuration.md` for Apache, `config/nginx/exclusions.json` for Nginx).
4. Re-enable `blocking` mode and re-test.

## Forwarding to syslog

The JSON security log can be shipped to the system journal/syslog instead of
(or in addition to) a file. Nothing about the log content changes: still no
query string, cookies, `Authorization` or POST bodies.

Nginx (inside `server {}`, with `naab-gate-logging.conf` included in
`http {}` as usual):

```nginx
access_log syslog:server=unix:/dev/log,tag=naab_gate,nohostname naabgate_json if=$naab_log;
```

Apache (server/VirtualHost scope, next to the `naabgate_json` `LogFormat`
from `dist/apache/naab-gate-logging.conf`):

```apache
CustomLog "|/usr/bin/logger -t naab-gate -p local1.info" naabgate_json env=NAAB_GATE_RULE
```

Piped `logger` runs as a child of Apache: keep the absolute path, do not
route it through a shell, and prefer a local socket/journal over UDP syslog
to a remote host unless that channel is itself protected — the log contains
client IPs and requested paths.

## Fail2ban (repeat offenders)

NaaB Gate already blocks each attack-shaped request; Fail2ban adds a
time-boxed IP ban for addresses that keep probing. Point a jail at the JSON
security log and match only `decision":"blocked"` lines — never
`would_block` (monitor mode must not ban anyone):

```ini
# /etc/fail2ban/filter.d/naab-gate.conf
[Definition]
failregex = ^.*"client_ip":"<HOST>".*"mode":"blocking","decision":"blocked"\}$
ignoreregex =
```

```ini
# /etc/fail2ban/jail.d/naab-gate.local
[naab-gate]
enabled  = true
filter   = naab-gate
logpath  = /var/log/nginx/naabgate-security.jsonl
maxretry = 10
findtime = 10m
bantime  = 1h
```

Adjust `logpath` to your Apache/Nginx JSON log. Start conservative
(`maxretry` 10, short `bantime`): a shared NAT/proxy address can aggregate
many unrelated users, and if the site sits behind a CDN or reverse proxy,
`client_ip` is only the real client when `mod_remoteip` /
`set_real_ip_from` is configured with your proxy's ranges (see above) —
banning the proxy's address would ban everyone. Test the filter against
your real log first with `fail2ban-regex /var/log/nginx/naabgate-security.jsonl /etc/fail2ban/filter.d/naab-gate.conf`
and confirm monitor-mode (`would_block`) lines do not match. The regex
above is regression-tested against the shipped JSON field order in
`tests/unit/test_logging_docs.py`.
