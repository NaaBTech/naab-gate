# Security policy

## Reporting a vulnerability in NaaB Gate

Please report suspected vulnerabilities in NaaB Gate itself (e.g. a rule bypass with a
concrete bypass payload, installer writing outside its target, generated config that can
be abused) through GitHub **private vulnerability reporting** on this repository
(Security → Report a vulnerability), or via the maintainer contact listed on the
repository page if private reporting is unavailable.

Do not open a public issue for an undisclosed bypass. Include: affected version, exact
request(s) demonstrating the issue against a stock Apache 2.4 + core block, and the
expected vs actual result.

False positives and detection gaps in normal operation are **not** vulnerabilities —
please file them as regular issues with the request shape (redact secrets), the rule ID,
and the legitimate application flow affected. See CONTRIBUTING.md.

## Scope notes

- NaaB Gate is a filtering layer, not a complete WAF; see docs/en/limitations.md for what
  it deliberately does not inspect or guarantee. Reports of the form "POST body attack was
  not blocked by the `.htaccess` edition" describe documented behavior, not a vulnerability.
- The optional bots module and the Advanced reference snippets in docs/en/advanced.md are
  explicitly not security boundaries (User-Agent trust, illustrative-only server config).
- Supported versions: the latest stable release (`1.0.x`). Earlier release
  candidates are not security-supported.
