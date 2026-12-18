# Advanced: server-configuration reference

Everything on this page requires access to the **main Apache configuration** (VirtualHost or
`httpd.conf`). None of it works from `.htaccess`, and none of it is part of the tested
0.1.0-rc.2 distribution — it is a reference for administrators, kept separate so shared-hosting
users are never led to paste invalid directives into `.htaccess` (a guaranteed HTTP 500).

## Server-scope hardening

```apache
# Fingerprint reduction (server/VirtualHost scope ONLY):
ServerTokens Prod
ServerSignature Off

# TRACE is answered by Apache core before .htaccess rewrite ever runs;
# this is the only reliable way to disable it:
TraceEnable off
```

## Rule-ID logging

The core block sets `NAAB_GATE_RULE` (e.g. `NG-003`) on every block. Log it at server level:

```apache
LogFormat "%h %t \"%m %U%q\" %>s %{NAAB_GATE_RULE}e" naabgate
CustomLog logs/naabgate-access.log naabgate
```

See logging.md for the full rationale and what not to log.

## Detection-only evaluation (reference sketch, not shipped)

The future Advanced edition is expected to follow the design proven by nG-SetEnvIf-class
projects: `SetEnvIfExpr` rules set `NAAB_GATE_RULE`, a final authorization block denies, and
the env var feeds logging — with a detection-only mode that logs without denying.
**This tier is not implemented or tested in 0.1.0-rc.2.** The sketch below is illustrative
of the shape only; treat any deployment of it as your own server engineering to validate:

```apache
# ILLUSTRATIVE ONLY — validate against your Apache build before production use.
SetEnvIfExpr "%{QUERY_STRING} =~ m#union(\s|%20|\+)+(all\s+)?select(?![A-Za-z0-9_])#i" NAAB_GATE_RULE=NG-003
<If "%{ENV:NAAB_GATE_RULE} == 'NG-003'">
    Require all denied
</If>
```

## Layering with ModSecurity / CRS

NaaB Gate is complementary to, not a substitute for, a body-aware engine. Where you control
the server, run ModSecurity with the OWASP Core Rule Set in front of/behind this layer and
keep the two attribution streams separate (ModSecurity audit log vs `NAAB_GATE_RULE`).
Do not describe the combined setup as "CRS-compatible NaaB Gate" — compatibility belongs to
the ModSecurity deployment, which must be tested on its own. Start CRS in detection-only
mode, tune paranoia level to your stack, and only then enable blocking.

## Reverse proxies / CDN notes

If Apache sits behind a proxy/CDN, `THE_REQUEST` and `%{REMOTE_ADDR}`-based logic reflect
the edge, not the client. NaaB Gate core uses neither remote-host matching (by design) nor
client IPs, so URL/QS rules remain valid; just verify the edge does not normalize URLs
before forwarding (some CDNs decode `%2e%2e` etc.), which would change what rules can see.
