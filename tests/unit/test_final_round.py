"""Regression tests for the 1.1.1 final-round adversarial audit fixes."""
import hashlib
import json
import math
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "fuzz"))
sys.path.insert(0, str(ROOT / "tests" / "security"))

import build as build_mod  # noqa: E402
import install as ap_inst  # noqa: E402
import install_nginx as ng_inst  # noqa: E402
import nginx_exclusions as ng_excl  # noqa: E402
import package_release as pkg_mod  # noqa: E402
import fuzz_rules  # noqa: E402
import check_regex_safety  # noqa: E402

REG = json.loads((ROOT / "rules/registry/rules.json").read_text(encoding="utf-8"))
RULES = {r["id"]: r for r in REG["rules"]}


def matches(rule_id, subject):
    pat = build_mod.effective_pattern(RULES[rule_id])
    return re.search(pat, subject, re.IGNORECASE | re.ASCII) is not None


class ExpandEncodedTests(unittest.TestCase):
    def test_letter_both_encoded_cases(self):
        self.assertEqual(build_mod.expand_encoded("a"), "(?:a|%61|%41)")
        self.assertTrue(matches("NG-003", "id=1 %55nion select 1"))
        self.assertTrue(matches("NG-003", "id=1 union %53elect 1"))

    def test_punctuation_and_escapes_expand(self):
        self.assertTrue(matches("NG-003", "id=1 union%2f%2a%2a%2fselect 1"))
        self.assertTrue(matches("NG-003", "id=1 union%28select 1"))
        self.assertTrue(matches("NG-010", "globals%3d1"))
        # \+ denotes the query-string space spelling, not a literal plus:
        # %2b (decoded '+') must not act as a keyword separator.
        self.assertFalse(matches("NG-003", "id=1 union%2bselect 1"))

    def test_class_expansion_is_exact(self):
        rx = re.compile("^" + build_mod.expand_encoded("[a-z]") + "$",
                        re.IGNORECASE | re.ASCII)
        for good in ("a", "Z", "%61", "%7a", "%41", "%5a"):
            self.assertTrue(rx.match(good), good)
        for bad in ("%3d", "%60", "%7b", "1", "%31"):
            self.assertFalse(rx.match(bad), bad)
        # Handler-name class must not match encoded punctuation.
        self.assertFalse(matches("NG-009", "x=<svg on%3d%3d=alert(1)>"))
        self.assertTrue(matches("NG-009", "x=<svg on%6coad=alert(1)>"))

    def test_digit_word_escapes_exact(self):
        self.assertTrue(matches("NG-006", "id=1 or %31=%31"))
        self.assertTrue(matches("NG-013", "f=.env.%6cocal"))
        self.assertFalse(matches("NG-013", "f=.env.example%3d1"))

    def test_effective_patterns_compile_under_pcre2(self):
        # Apache/Nginx compile these with PCRE2, whose compiled-pattern
        # size limit rejects large bounded group repeats that Python re
        # accepts. grep -P is the same engine family; skip when absent.
        grep = shutil.which("grep")
        if not grep:
            self.skipTest("grep not available")
        probe = subprocess.run([grep, "-P", "-q", "a"], input=b"a\n",
                               capture_output=True)
        if probe.returncode not in (0, 1):
            self.skipTest("grep -P (PCRE) not supported on this host")
        for rule in REG["rules"]:
            pat = build_mod.effective_pattern(rule)
            proc = subprocess.run([grep, "-P", "-i", "-q", "--", pat],
                                  input=b"x\n", capture_output=True)
            self.assertIn(proc.returncode, (0, 1),
                          f"{rule['id']}: PCRE compile failed: "
                          f"{proc.stderr.decode(errors='replace')[:120]}")

    def test_lookbehind_not_expanded(self):
        pat = build_mod.expand_encoded(r"(?<![A-Za-z0-9])hydra(?![A-Za-z0-9])")
        self.assertIn(r"(?<![A-Za-z0-9])", pat)
        re.compile(pat, re.IGNORECASE | re.ASCII)


class RegistryFinalRoundTests(unittest.TestCase):
    def test_comment_separators(self):
        for subj in ("id=1 union/*a*b*c*/select 1",
                     "id=1 union-- note%0aselect 1",
                     "id=1 union%23note%0aselect 1",
                     "id=1 union(all select 1",
                     "id=1 union all(select 1",
                     "id=1/*!50000union*/select 1"):
            self.assertTrue(matches("NG-003", subj), subj)
        self.assertFalse(matches("NG-003", "q=unionselect committee"))

    def test_tautology_variants(self):
        for subj in ("id=1 or((1=1))", "id=1 or 1 in(1)", "id=1 or 1!=2",
                     "id=1 or 1<>2", "id=1 or 1<=>1", "id=1 or 0x1=1",
                     "id=1 or -1=-1", "id=1 xor 1=1", "id=1||1=1",
                     "id=1%26%261=1", "id=1 or 'a%20b'='a%20b'"):
            self.assertTrue(matches("NG-006", subj), subj)
        for subj in ("q=fish and chips", "filter=color%3dred and size%3d2"):
            self.assertFalse(matches("NG-006", subj), subj)

    def test_handler_cross_param_and_plus(self):
        self.assertTrue(matches("NG-009", "x=<svg onload+=alert(1)>"))
        self.assertFalse(matches("NG-009", "x=<div&onload=alert(1)>"))
        self.assertFalse(matches("NG-009", "a=<p&b=onerror=alert(1)>"))

    def test_traversal_boundaries(self):
        for subj in ("s=wait...", "price=100..", "q=hello.../world"):
            self.assertFalse(matches("NG-002", subj), subj)
        self.assertTrue(matches("NG-002", "file=../../etc/passwd"))
        self.assertTrue(matches("NG-002", "file=%2f..%2fsecret"))
        self.assertFalse(matches("NG-016", "GET /blog/hello.../world HTTP/1.1"))
        self.assertTrue(matches("NG-016", "GET /.../secret HTTP/1.1"))

    def test_data_wrapper_and_scheme(self):
        self.assertTrue(matches("NG-012", "file=data:text/plain;base64,PD9waHA="))
        self.assertTrue(matches("NG-012", "file=data:,hello"))
        self.assertFalse(matches("NG-012", "q=metadata:text/plain notes"))
        self.assertTrue(matches("NG-008", "next=jav%09ascript:alert(1)"))
        self.assertTrue(matches("NG-008", "next=javascript&colon;alert(1)"))
        self.assertTrue(matches("NG-008", "next=javascript&#00058;alert(1)"))
        self.assertFalse(matches("NG-008", "q=metadata:text/html explained"))

    def test_shell_commands(self):
        for subj in ("x=1;/bin/id", "x=1;env", "x=1%26env",
                     "x=1|/usr/bin/env", "x=1;(id)", "host=a|printenv"):
            self.assertTrue(matches("NG-030", subj), subj)
        for subj in ("sort=name|title", "cat=3;dog=4", "x=1;echo=hi"):
            self.assertFalse(matches("NG-030", subj), subj)

    def test_boundaries_and_fp_fixes(self):
        self.assertFalse(matches("NG-013", "page=darwin.ini guide"))
        self.assertFalse(matches("NG-005", "q=information_schema2 guide"))
        self.assertTrue(matches("NG-005", "q=information_schema.tables"))
        self.assertFalse(matches("NG-021", "/downloads/app.tar.xz"))
        self.assertFalse(matches("NG-021", "/downloads/backup-plugin.zip"))
        self.assertFalse(matches("NG-021", "/downloads/database-exporter.zip"))
        self.assertFalse(matches("NG-021", "/downloads/dump-truck-manual.zip"))
        self.assertTrue(matches("NG-021", "/site-backup-2026.tar.gz"))
        self.assertTrue(matches("NG-021", "/database-backup.zip"))
        self.assertFalse(matches("NG-018", "/.env.production.example"))
        self.assertFalse(matches("NG-018", "/.env.example.json"))
        self.assertTrue(matches("NG-018", "/.env.example.local"))
        self.assertFalse(matches("NG-101", "HydraBrowser/2.0"))
        self.assertTrue(matches("NG-101", "sqlmap/1.0"))
        self.assertTrue(matches("NG-018", "/.env;jsessionid=1"))
        self.assertTrue(matches("NG-029", "GET /files/a%5cb.txt HTTP/1.1"))
        self.assertTrue(matches("NG-017", "GET /x/%c0%bcscript HTTP/1.1"))


class InstallerFinalRoundTests(unittest.TestCase):
    def test_apache_upgrade_in_situ_preserves_position(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            target.write_text(
                "RewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n"
                "# BEGIN NAAB GATE 1.0.0 [CORE]\nold\n# END NAAB GATE 1.0.0\n"
                "# WordPress\n", encoding="utf-8")
            plan = ap_inst.install(target, apply=False)
            self.assertIn("1.0.0 -> " + REG["registry_version"], plan)
            # Wholesale-replacement warning is intentional (manual edits
            # inside the markers are discarded); no conflict/stranded warning.
            self.assertIn("replaced wholesale", plan)
            self.assertNotIn("BELOW the core block", plan)
            ap_inst.install(target, apply=True)
            text = target.read_text(encoding="utf-8")
            self.assertLess(text.index("NAAB_GATE_MODE:monitor"),
                            text.index("# BEGIN NAAB GATE"))
            self.assertTrue(text.endswith("# WordPress\n"))
            self.assertEqual(text.count("[CORE]"), 1)

    def test_apache_status_reports_non_core_and_bots_only(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            target.write_text(
                "# BEGIN NAAB GATE 1.1.0 [OPTIONAL BOTS MODULE (not included by default)]\n"
                "RewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n"
                "# END NAAB GATE 1.1.0\n"
                "# BEGIN NAAB GATE HARDENING (optional companion module)\n"
                "Options -Indexes\n# END NAAB GATE HARDENING\n", encoding="utf-8")
            st = ap_inst.status(target)
            self.assertFalse(st["installed"])
            self.assertEqual(st["blocks"]["bots"], "1.1.0")
            self.assertIn("hardening", st["blocks"])
            # No spurious stranded warning from the bots enforcement line.
            plan = ap_inst.install(target, apply=False)
            self.assertNotIn("stranded", plan)
            self.assertNotIn("NAAB_GATE_MODE / NAAB_GATE_DISABLE", plan)

    def test_nginx_mode_preservation_and_plan(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            conf = td / "nginx.conf"
            conf.write_text(
                "events {}\nhttp { server { listen 80; server_name a.example; } "
                "server { listen 81; server_name b.example; } }\n", encoding="utf-8")
            idir = td / "naab-gate"
            idir.mkdir()
            (idir / "naab-gate-mode.conf").write_text("# custom mode\n")
            (idir / "naab-gate-maps.conf").write_text("stale\n")
            with mock.patch.object(ng_inst, "find_nginx_binary", return_value=None):
                plan = ng_inst.install_nginx(conf, install_dir=idir, apply=False)
                self.assertIn("PRESERVE existing customized", plan)
                self.assertIn("OVERWRITE existing file", plan)
                self.assertIn("only the FIRST", plan)
                ng_inst.install_nginx(conf, install_dir=idir, apply=True)
            self.assertEqual((idir / "naab-gate-mode.conf").read_text(),
                             "# custom mode\n")
            self.assertNotEqual((idir / "naab-gate-maps.conf").read_text(),
                                "stale\n")
            # --force overwrites the customized mode file on reinstall.
            with mock.patch.object(ng_inst, "find_nginx_binary", return_value=None):
                ng_inst.remove_nginx(conf, apply=True)
                ng_inst.install_nginx(conf, install_dir=idir, apply=True,
                                      force=True)
            self.assertNotEqual((idir / "naab-gate-mode.conf").read_text(),
                                "# custom mode\n")

    def test_nginx_binary_identity_and_status_alias(self):
        with self.assertRaises(ng_inst.NginxInstallError):
            ng_inst.find_nginx_binary("/bin/true")
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            conf = td / "nginx.conf"
            conf.write_text("events {}\nhttp { server { listen 80; } }\n",
                            encoding="utf-8")
            idir = td / "naab-gate"
            with mock.patch.object(ng_inst, "find_nginx_binary", return_value=None):
                ng_inst.install_nginx(conf, install_dir=idir, apply=True)
            link = td / "link.conf"
            try:
                link.symlink_to(conf)
            except OSError:
                self.skipTest("symlinks unavailable")
            st = ng_inst.status_nginx(conf, server_conf=link)
            self.assertTrue(st["http_installed"] and st["server_installed"])


class ExclusionFinalRoundTests(unittest.TestCase):
    IDS = set(RULES)

    def test_wildcard_and_underscore_hosts(self):
        for hosts in (["*.example.org"], ["_"], ["example.org."]):
            data = {"schema_version": 1, "exclusions": [
                {"rule": "NG-003", "hosts": hosts, "reason": "t"}]}
            self.assertEqual(ng_excl.validate_exclusions(data, self.IDS), [],
                             hosts)
        data = {"schema_version": 1, "exclusions": [
            {"rule": "NG-003", "hosts": ["*.example.org"], "reason": "t"}]}
        pat = ng_excl._entry_to_map_pattern(data["exclusions"][0])
        rx = re.compile(pat[1:])
        self.assertTrue(rx.match("*.example.org|GET|/x"))
        self.assertFalse(rx.match("www.example.org|GET|/x"))
        data["exclusions"][0]["hosts"] = ["example.org."]
        rx = re.compile(ng_excl._entry_to_map_pattern(data["exclusions"][0])[1:])
        self.assertTrue(rx.match("example.org|GET|/x"))
        self.assertTrue(rx.match("example.org.|GET|/x"))


class PackageAndToolsFinalRoundTests(unittest.TestCase):
    def test_package_stale_vs_source_and_extra_files(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td)
            pkg_mod.build(out)
            pkg_mod.verify_existing(out)
            (out / "notes.txt").write_text("stray\n")
            with self.assertRaises(pkg_mod.PackageError):
                pkg_mod.verify_existing(out)
            (out / "notes.txt").unlink()
            manifest = json.loads((out / "MANIFEST.json").read_text())
            manifest["files"]["README.md"] = "0" * 64
            (out / "MANIFEST.json").write_text(json.dumps(manifest))
            with self.assertRaises(pkg_mod.PackageError):
                pkg_mod.verify_existing(out)

    def test_package_manifest_must_be_object_with_files(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td)
            pkg_mod.build(out)
            (out / "MANIFEST.json").write_text("[]\n")
            with self.assertRaises(pkg_mod.PackageError):
                pkg_mod.verify_existing(out)
            pkg_mod.build(out)
            manifest = json.loads((out / "MANIFEST.json").read_text())
            del manifest["files"]
            (out / "MANIFEST.json").write_text(json.dumps(manifest))
            with self.assertRaises(pkg_mod.PackageError):
                pkg_mod.verify_existing(out)
            (out / "MANIFEST.json").write_bytes(b"\xff\xfe{}")
            with self.assertRaises(pkg_mod.PackageError):
                pkg_mod.verify_existing(out)

    def test_nan_inf_budget_rejected(self):
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                fuzz_rules.run_fuzz(budget_ms=bad)
            with self.assertRaises(SystemExit):
                check_regex_safety.main(["--budget-ms", str(bad)])
            with self.assertRaises(SystemExit):
                fuzz_rules.main(["--budget-ms", str(bad)])


if __name__ == "__main__":
    unittest.main()
