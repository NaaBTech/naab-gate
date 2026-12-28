"""Regression tests for the 2026-12-23 deep-review fixes."""
import copy
import json
import pathlib
import re
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "soak"))

import build as build_mod  # noqa: E402
import install as ap_inst  # noqa: E402
import install_nginx as ng_inst  # noqa: E402
import nginx_exclusions as ng_excl  # noqa: E402
import package_release as pkg_mod  # noqa: E402

REG = json.loads((ROOT / "rules/registry/rules.json").read_text(encoding="utf-8"))
RULES = {r["id"]: r for r in REG["rules"]}


def matches(rule_id, subject):
    pat = build_mod.effective_pattern(RULES[rule_id])
    return re.search(pat, subject, re.IGNORECASE | re.ASCII) is not None


class EncodedLetterBypassTests(unittest.TestCase):
    def test_percent_encoded_keywords_match(self):
        cases = [
            ("NG-003", "id=1 %75nion select 1"),
            ("NG-003", "id=1 union distinct select 1"),
            ("NG-003", "id=1 /*!50000union*/ select 1"),
            ("NG-006", "id=1 %6fr 1=1"),
            ("NG-006", "id=1 or/**/1=1"),
            ("NG-007", "q=<%73cript>alert(1)"),
            ("NG-013", "f=%65tc/passwd"),
            ("NG-013", "f=wp%2dconfig.php"),
            ("NG-002", "f=..%2f..%2fetc"),
            ("NG-002", "f=.%2e/%2e./etc"),
        ]
        for rid, subj in cases:
            self.assertTrue(matches(rid, subj), f"{rid} should match {subj!r}")

    def test_benign_lookalikes_do_not_match(self):
        self.assertFalse(matches("NG-009", "q=<div data-only=1>"))
        self.assertFalse(matches("NG-009", "q=<p online=1>"))
        self.assertTrue(matches("NG-009", "q=<img src=x onerror=alert(1)>"))

    def test_ng030_command_injection(self):
        for subj in ("ping=127.0.0.1|whoami", "x=1;id", "x=$(id)", "x=1&&cat /etc/passwd"):
            self.assertTrue(matches("NG-030", subj), subj)
        for subj in ("filter_color=red|blue", "q=hello;world", "sort=name|title"):
            self.assertFalse(matches("NG-030", subj), subj)

    def test_ng017_ng029_scoped_to_path(self):
        self.assertFalse(matches("NG-017", "GET /?s=I+%3C3+you HTTP/1.1"))
        self.assertTrue(matches("NG-017", "GET /%3cscript%3e HTTP/1.1"))
        self.assertFalse(matches("NG-029", "GET /?q=C:\\Users HTTP/1.1"))


class NginxMappingTests(unittest.TestCase):
    def test_request_uri_maps_to_uri_not_request_uri(self):
        maps = (ROOT / "dist/nginx/naab-gate-maps.conf").read_text(encoding="utf-8")
        self.assertIn("map $uri $naab_ng018", maps)
        self.assertNotIn("map $request_uri $naab_ng018", maps)

    def test_mode_keyed_on_server_name_not_host(self):
        mode = (ROOT / "dist/nginx/naab-gate-mode.conf").read_text(encoding="utf-8")
        self.assertIn("map $server_name $naab_mode", mode)
        self.assertNotIn("map $host", mode)


class RegistryValidationTests(unittest.TestCase):
    def _mutated(self, fn):
        data = copy.deepcopy(REG)
        fn(data)
        return data

    def test_rejects_empty_and_noop_registry(self):
        self.assertTrue(build_mod.validate(self._mutated(lambda d: d.update(rules=[]))))

    def test_rejects_string_default_enabled(self):
        self.assertTrue(build_mod.validate(self._mutated(
            lambda d: d["rules"][0].update(default_enabled="false"))))

    def test_rejects_unknown_field_and_bad_patterns(self):
        self.assertTrue(build_mod.validate(self._mutated(
            lambda d: d["rules"][0].update(apache_mach="x"))))
        for pat in (r"\u0061", "!^/admin", "$host", "(?P<n>a)"):
            self.assertTrue(build_mod.validate(self._mutated(
                lambda d, p=pat: d["rules"][0].update(pattern=p))), pat)

    def test_build_rejects_unknown_flag(self):
        with self.assertRaises(SystemExit) as cm:
            build_mod.main(["--chek"])
        self.assertEqual(cm.exception.code, 2)


class ExclusionTests(unittest.TestCase):
    IDS = set(RULES)

    def test_backslash_path_rejected(self):
        data = {"schema_version": 1, "exclusions": [
            {"rule": "NG-003", "path_prefix": "/\\d", "reason": "test"}]}
        self.assertTrue(ng_excl.validate_exclusions(data, self.IDS))

    def test_schema_version_strict_and_unknown_keys(self):
        for bad in ({"schema_version": True, "exclusions": []},
                    {"schema_version": 1, "exclusions": [], "bogus": 1}):
            self.assertTrue(ng_excl.validate_exclusions(bad, self.IDS), bad)

    def test_global_exclusion_warns_and_path_case_sensitive(self):
        data = {"schema_version": 1, "exclusions": [
            {"rule": "NG-003", "path_prefix": "/Search", "reason": "test"}]}
        self.assertEqual(ng_excl.validate_exclusions(data, self.IDS), [])
        global_data = {"schema_version": 1, "exclusions": [{"rule": "NG-003", "reason": "test"}]}
        self.assertTrue(ng_excl.exclusion_warnings(global_data))
        pat = ng_excl._entry_to_map_pattern(data["exclusions"][0])
        rx = re.compile(pat[1:])
        self.assertTrue(rx.match("example.com|GET|/Search"))
        self.assertFalse(rx.match("example.com|GET|/search"))


class InstallerSafetyTests(unittest.TestCase):
    def test_explicit_bad_binary_is_hard_error(self):
        with self.assertRaises(ng_inst.NginxInstallError):
            ng_inst.find_nginx_binary("/nonexistent/nginx-typo")

    def test_install_dir_injection_rejected(self):
        with self.assertRaises(ng_inst.NginxInstallError):
            ng_inst._validate_install_dir('/etc/nginx; } location / { return 200 "x";')

    def test_backup_dir_outside_sites_enabled_glob(self):
        p = pathlib.Path("/etc/nginx/sites-enabled/example.com")
        self.assertNotIn("sites-enabled", str(ng_inst._backup_dir(p)))

    def test_same_file_alias(self):
        with tempfile.TemporaryDirectory() as td:
            a = pathlib.Path(td) / "nginx.conf"
            a.write_text("http {}\n")
            self.assertTrue(ng_inst._same_file(a, pathlib.Path(td) / "./nginx.conf"))

    def test_apache_stranded_mode_warning(self):
        text = ("RewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n"
                "# BEGIN NAAB GATE 1.0.0 [CORE]\nx\n# END NAAB GATE 1.0.0\n")
        # Any pre-existing mode line warns (core is inserted at the top).
        self.assertTrue(ap_inst._stranded_mode_warnings(text))
        stranded = ("# BEGIN NAAB GATE 1.0.0 [CORE]\nx\n# END NAAB GATE 1.0.0\n"
                    "RewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n")
        self.assertTrue(ap_inst._stranded_mode_warnings(stranded))


class PackageVerifyTests(unittest.TestCase):
    def test_verify_existing_detects_corruption_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td)
            pkg_mod.build(out)
            pkg_mod.verify_existing(out)  # clean: no raise
            sums = out / "SHA256SUMS"
            before = sums.read_bytes()
            sums.write_text("0" * 64 + "  " + pkg_mod.archive_name() + "\n")
            with self.assertRaises(Exception):
                pkg_mod.verify_existing(out)
            self.assertNotEqual(sums.read_bytes(), before)  # our edit, not verify's
            self.assertEqual(sums.read_text().count("\n"), 1)


if __name__ == "__main__":
    unittest.main()
