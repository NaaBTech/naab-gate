import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import build as build_mod  # noqa: E402
import evaluate_rules  # noqa: E402
import install_nginx  # noqa: E402


class CookieModuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reg = json.loads((ROOT / "rules/registry/rules.json").read_text(encoding="utf-8"))
        cls.cookie = [r for r in cls.reg["rules"] if r["module"] == "cookie"]

    def test_cookie_rules_are_opt_in_only(self):
        self.assertEqual([r["id"] for r in self.cookie], ["NG-104", "NG-105", "NG-106"])
        self.assertTrue(all(not r["default_enabled"] for r in self.cookie))
        core = (ROOT / "dist/apache/.htaccess").read_text(encoding="utf-8")
        for r in self.cookie:
            self.assertNotIn(r["id"], core)
        optional = (ROOT / "dist/apache/cookie.htaccess.optional").read_text(encoding="utf-8")
        for r in self.cookie:
            self.assertIn(r["id"], optional)

    def test_cookie_examples_and_corpora(self):
        for r in self.cookie:
            rx = re.compile(build_mod.effective_pattern(r), re.IGNORECASE | re.ASCII)
            for ex in r["positive_examples"]:
                self.assertTrue(rx.search(ex), (r["id"], ex))
            for ex in r["negative_examples"]:
                self.assertFalse(rx.search(ex), (r["id"], ex))
        oc = evaluate_rules._evaluate_optional_cookie(self.reg)
        self.assertEqual((oc["tp"], oc["tn"], oc["fp"], oc["fn"]), (12, 12, 0, 0))

    def test_nginx_cookie_opt_in_files(self):
        default_selected = install_nginx._selected_dist_files(False, False, False)
        self.assertNotIn("naab-gate-cookie-maps.conf", default_selected)
        self.assertNotIn("naab-gate-cookie-server.conf", default_selected)
        selected = install_nginx._selected_dist_files(False, False, False, with_cookie=True)
        self.assertIn("naab-gate-cookie-maps.conf", selected)
        self.assertIn("naab-gate-cookie-server.conf", selected)

    def test_litespeed_is_experimental_not_supported(self):
        compat = (ROOT / "docs/en/compatibility.md").read_text(encoding="utf-8")
        self.assertIn("Experimental / unverified", compat)
        self.assertNotIn("| LiteSpeed Enterprise | **Supported", compat)
        self.assertNotIn("| OpenLiteSpeed | **Supported", compat)


if __name__ == "__main__":
    unittest.main()
