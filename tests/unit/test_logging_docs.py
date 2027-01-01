"""The documented Fail2ban filter must match the shipped JSON log shape.

Extracts the failregex from docs/en/logging.md (and the fa mirror) and
checks it against sample lines in the exact field order emitted by
dist/apache/naab-gate-logging.conf and dist/nginx/naab-gate-logging.conf:
blocked lines match and capture the client IP; monitor-mode
(would_block) lines and unrelated lines must not match, so enabling
monitor mode can never ban anyone.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

BLOCKED = (
    '{"timestamp":"2027-01-01T00:00:00+0330","rule_id":"NG-003",'
    '"severity":"high","confidence":"high","category":"sqli",'
    '"client_ip":"203.0.113.7","host":"example.com","path":"/",'
    '"method":"GET","user_agent":"curl/8","status":403,'
    '"mode":"blocking","decision":"blocked"}'
)
WOULD_BLOCK = BLOCKED.replace('"status":403', '"status":200').replace(
    '"mode":"blocking","decision":"blocked"',
    '"mode":"monitor","decision":"would_block"',
)


def documented_failregex(rel):
    for line in (ROOT / rel).read_text(encoding="utf-8").splitlines():
        if line.startswith("failregex = "):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"no failregex documented in {rel}")


class Fail2banDocTests(unittest.TestCase):
    def check(self, rel):
        pattern = documented_failregex(rel).replace(
            "<HOST>", r"(?P<host>[0-9a-fA-F.:]+)")
        match = re.search(pattern, BLOCKED)
        self.assertIsNotNone(match, f"{rel}: blocked line must match")
        self.assertEqual(match.group("host"), "203.0.113.7")
        self.assertIsNone(re.search(pattern, WOULD_BLOCK),
                          f"{rel}: would_block must never match")
        self.assertIsNone(re.search(pattern, "ordinary access log line"))
        spoofed = WOULD_BLOCK.replace(
            '"user_agent":"curl/8"',
            '"user_agent":"curl/8 \\"decision\\":\\"blocked\\""',
        )
        self.assertIsNone(re.search(pattern, spoofed),
                          f"{rel}: spoofed user_agent must never match")
        spoofed_tail = WOULD_BLOCK.replace(
            '"mode":"monitor","decision":"would_block"',
            '"mode":"monitor","decision":"would_block","note":"\\"mode\\":\\"blocking\\",\\"decision\\":\\"blocked\\""',
        )
        self.assertIsNone(re.search(pattern, spoofed_tail),
                          f"{rel}: non-terminal spoofed fields must never match")

    def test_en_filter(self):
        self.check("docs/en/logging.md")

    def test_fa_filter_matches_en(self):
        self.assertEqual(documented_failregex("docs/fa/logging.md"),
                         documented_failregex("docs/en/logging.md"))
        self.check("docs/fa/logging.md")

    def test_syslog_examples_keep_conditional_logging(self):
        en = (ROOT / "docs/en/logging.md").read_text(encoding="utf-8")
        self.assertIn("syslog:server=unix:/dev/log", en)
        self.assertIn("if=$naab_log", en)
        self.assertIn("env=NAAB_GATE_RULE", en)


if __name__ == "__main__":
    unittest.main()
