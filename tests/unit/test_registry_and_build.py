"""Unit tests for the rule registry, generated dist files, and installer.

Run: python -m unittest discover -s tests/unit -v
Integration against real Apache lives in tests/integration (not run here).
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "integration"))

import build as build_mod  # noqa: E402
import check_links as links_mod  # noqa: E402
import install as install_mod  # noqa: E402
import package_release as pkg_mod  # noqa: E402


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build_mod.load_registry()

    def test_registry_validation_passes(self):
        self.assertEqual(build_mod.validate(self.data), [])

    def test_validate_rejects_config_injection(self):
        # Patterns/names flow into generated Apache/Nginx config lines;
        # newlines/quotes must be rejected at registry validation time.
        import copy
        for mutate, label in [
            (lambda r: r.update(pattern="x\nRewriteRule evil"), "newline in pattern"),
            (lambda r: r.update(pattern='x"quoted"'), "double-quote in pattern"),
            (lambda r: r.update(pattern="x\ty"), "tab in pattern"),
            (lambda r: r.update(pattern="x\\"), "trailing backslash in pattern"),
            (lambda r: r.update(name="Bad\nName"), "newline in name"),
            (lambda r: r.update(id="BAD-1"), "malformed id"),
        ]:
            with self.subTest(label=label):
                data = copy.deepcopy(self.data)
                mutate(data["rules"][0])
                errors = build_mod.validate(data)
                self.assertTrue(errors, label)

    def test_validate_rejects_bad_registry_version(self):
        # registry_version lands verbatim in generated marker lines; a value
        # with whitespace/newlines would corrupt or inject config lines.
        import copy
        for bad in ["1.0.0\n# END NAAB GATE x", "1.0", "v1.0.0", "1.0.0 ", ""]:
            with self.subTest(version=bad):
                data = copy.deepcopy(self.data)
                data["registry_version"] = bad
                errors = build_mod.validate(data)
                self.assertTrue(any("registry_version" in e for e in errors), errors)

    def test_ng021_no_catastrophic_backtracking(self):
        import re
        import time
        rule = next(r for r in self.data["rules"] if r["id"] == "NG-021")
        rx = re.compile(rule["pattern"], re.IGNORECASE)
        for adv in ("/backup" * 500 + "x", "/" + "a" * 3000 + ".zip", "/" + "backup/" * 500 + "x"):
            t0 = time.perf_counter()
            self.assertIsNone(rx.search(adv))
            self.assertLess((time.perf_counter() - t0) * 1000, 50.0, f"slow match on len={len(adv)}")

    def test_ng006_and_ng018_regression_cases(self):
        import re
        by_id = {r["id"]: re.compile(build_mod.effective_pattern(r), re.IGNORECASE | re.ASCII) for r in self.data["rules"]}
        self.assertIsNotNone(by_id["NG-006"].search("id=1%20OR%201%3D1"))
        self.assertIsNotNone(by_id["NG-006"].search("user=admin%27%20OR%20%271%27%3D%271"))
        self.assertIsNone(by_id["NG-006"].search("filter=score%3D1"))
        self.assertIsNotNone(by_id["NG-009"].search("x=<img%20src=x%20onerror%3Dalert(1)>"))
        self.assertIsNotNone(by_id["NG-027"].search("/p/<img%20src=x%20onerror%3Dalert(1)>"))
        self.assertIsNotNone(by_id["NG-018"].search("/.env.example.secret"))
        self.assertIsNotNone(by_id["NG-018"].search("/.env.production.local"))
        self.assertIsNone(by_id["NG-018"].search("/.env.example"))

    def test_unique_ids_and_counts(self):
        rules = self.data["rules"]
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)))
        core = [r for r in rules if r["module"] == "core" and r["default_enabled"]]
        bots = [r for r in rules if r["module"] == "bots"]
        self.assertGreaterEqual(len(core), 25)
        self.assertEqual(len(bots), 3)
        for r in core:
            self.assertTrue(r["id"].startswith("NG-0"), r["id"])
        for r in bots:
            self.assertTrue(r["id"].startswith("NG-1"), r["id"])
            self.assertFalse(r["default_enabled"], r["id"])


class DistTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build_mod.load_registry()
        cls.core_text = (ROOT / "dist" / "apache" / ".htaccess").read_text(encoding="utf-8")
        cls.bots_text = (ROOT / "dist" / "apache" / "bots.htaccess.optional").read_text(encoding="utf-8")

    def test_build_check_passes(self):
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "build.py"), "--check"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_core_contains_each_enabled_rule_once(self):
        for r in self.data["rules"]:
            if r["module"] == "core" and r["default_enabled"]:
                self.assertEqual(self.core_text.count(f"E=NAAB_GATE_RULE:{r['id']}"), 1, r["id"])
                self.assertNotIn(f"E=NAAB_GATE_RULE:{r['id']}", self.bots_text, r["id"])

    def test_bots_module_only_in_optional_file(self):
        for r in self.data["rules"]:
            if r["module"] == "bots":
                self.assertIn(f"E=NAAB_GATE_RULE:{r['id']}", self.bots_text)
                self.assertNotIn(f"E=NAAB_GATE_RULE:{r['id']}", self.core_text)

    def test_markers_and_mechanism_warnings(self):
        self.assertIn("# BEGIN NAAB GATE", self.core_text)
        self.assertIn("# END NAAB GATE", self.core_text)
        self.assertIn("does NOT inspect the request body", self.core_text)
        self.assertIn("E=NAAB_GATE_DISABLE:1", self.core_text)
        self.assertNotIn("SetEnv NAAB_GATE", self.core_text)
        # Every rule_pattern RewriteRule (NG-027) must carry [NC] for parity
        # with RewriteCond [NC] and Nginx ~*. Enforcement ([F]) happens once
        # at the bottom gate so Monitor Mode can detect without blocking.
        ng027_lines = [ln for ln in self.core_text.splitlines() if "E=NAAB_GATE_RULE:NG-027," in ln]
        self.assertEqual(len(ng027_lines), 1, ng027_lines)
        self.assertIn("[NC,E=NAAB_GATE_RULE:NG-027,", ng027_lines[0])
        self.assertIn("[F,E=NAAB_GATE_DECISION:blocked,E=NAAB_GATE_MODE:blocking]", self.core_text)

    def test_hsts_active_directive_is_host_only(self):
        # Audit rc1 P1 + rc2 P2: shipped default must be host-only; the
        # includeSubDomains variant may exist only as a commented opt-in.
        hardening = (ROOT / "dist" / "apache" / "hardening.htaccess.optional").read_text(encoding="utf-8")
        active = [ln.strip() for ln in hardening.splitlines()
                  if "Strict-Transport-Security" in ln and not ln.strip().startswith("#")]
        self.assertEqual(len(active), 1, active)
        self.assertIn("max-age=63072000", active[0])
        self.assertNotIn("includeSubDomains", active[0])
        commented = [ln for ln in hardening.splitlines() if "includeSubDomains" in ln]
        self.assertTrue(commented, "opt-in variant should be present as a comment")
        self.assertTrue(all(ln.strip().startswith("#") for ln in commented), commented)

    def test_fixture_coverage_every_core_rule(self):
        fixtures = json.loads((ROOT / "tests" / "fixtures" / "requests.json").read_text(encoding="utf-8"))
        blocked_names = " ".join(c["name"] for c in fixtures["core_block"])
        for r in self.data["rules"]:
            if r["module"] == "core" and r["default_enabled"]:
                self.assertIn(r["id"], blocked_names, f"no Apache fixture for {r['id']}")


class NginxDistTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build_mod.load_registry()
        cls.maps = (ROOT / "dist" / "nginx" / "naab-gate-maps.conf").read_text(encoding="utf-8")
        cls.server = (ROOT / "dist" / "nginx" / "naab-gate-server.conf").read_text(encoding="utf-8")
        cls.bots_maps = (ROOT / "dist" / "nginx" / "naab-gate-bots-maps.conf").read_text(encoding="utf-8")
        cls.bots_server = (ROOT / "dist" / "nginx" / "naab-gate-bots-server.conf").read_text(encoding="utf-8")

    def test_core_rules_once_in_maps_and_server(self):
        for r in self.data["rules"]:
            if r["module"] == "core" and r["default_enabled"]:
                # Oversized patterns split into sub-maps plus one combiner
                # map; the rule ID appears once per sub-map and once as
                # the combiner result. The combiner target var is unique.
                var = "$naab_" + r["id"].replace("-", "").lower()
                self.assertEqual(self.maps.count(f" {var} {{"), 1, r["id"])
                self.assertGreaterEqual(self.maps.count(f'"{r["id"]}"'), 1, r["id"])
                self.assertEqual(self.server.count(f'set $naab_rule "{r["id"]}";'), 1, r["id"])
                self.assertNotIn(f'"{r["id"]}"', self.bots_maps, r["id"])

    def test_bots_rules_only_in_bots_files(self):
        for r in self.data["rules"]:
            if r["module"] == "bots":
                self.assertEqual(self.bots_maps.count(f'"{r["id"]}"'), 1, r["id"])
                self.assertEqual(self.bots_server.count(f'set $naab_rule "{r["id"]}";'), 1, r["id"])
                self.assertNotIn(f'"{r["id"]}"', self.maps, r["id"])

    def test_no_apache_syntax_in_nginx_files(self):
        for text in (self.maps, self.server, self.bots_maps, self.bots_server):
            self.assertNotIn("RewriteCond", text)
            self.assertNotIn("%{", text)

    def test_hardening_snippet_exists(self):
        hardening = (ROOT / "dist" / "nginx" / "naab-gate-hardening.conf").read_text(encoding="utf-8")
        self.assertIn("location ~*", hardening)
        self.assertIn("X-Content-Type-Options", hardening)
        # HSTS must not be active by default in the snippet either.
        active = [ln.strip() for ln in hardening.splitlines()
                  if "Strict-Transport-Security" in ln and not ln.strip().startswith("#")]
        self.assertEqual(active, [])


class CheckLinksTests(unittest.TestCase):
    def test_extract_targets_titles_and_angles(self):
        text = '[a](docs/x.md "Title") [b](<docs/y.md>) [c](https://example.com) [d](#anchor)'
        self.assertEqual(links_mod.extract_targets(text),
                         ["docs/x.md", "docs/y.md", "https://example.com", "#anchor"])

    def test_extract_targets_ignores_code_fences(self):
        text = '[ok](a.md)\n```markdown\n[ignored](missing.md)\n```\n[also](b.md)\n'
        self.assertEqual(links_mod.extract_targets(text), ["a.md", "b.md"])


class InteractiveInstallerTests(unittest.TestCase):
    def _run(self, target, answers):
        it = iter(answers)
        out = []
        rc = install_mod.run_interactive(input_fn=lambda _p="": next(it), print_fn=out.append)
        return rc, "\n".join(out)

    def test_status_flow(self):
        with tempfile.TemporaryDirectory() as td:
            target = str(pathlib.Path(td) / ".htaccess")
            rc, out = self._run(target, [target, "2"])
            self.assertEqual(rc, 0)
            self.assertIn("installed: False", out)

    def test_install_decline_changes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            target.write_text("# WP\nRewriteEngine On\n", encoding="utf-8")
            rc, out = self._run(str(target), [str(target), "1", "n"])
            self.assertEqual(rc, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), "# WP\nRewriteEngine On\n")
            self.assertEqual(list(pathlib.Path(td).glob("*.naabgate-backup-*")), [])
            self.assertIn("No changes made", out)

    def test_install_accept_then_remove_accept_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            original = b"# WP\r\nRewriteEngine On\r\n"
            target.write_bytes(original)
            rc, _ = self._run(str(target), [str(target), "1", "y"])
            self.assertEqual(rc, 0)
            self.assertIn(b"# BEGIN NAAB GATE", target.read_bytes())
            rc, _ = self._run(str(target), [str(target), "3", "y"])
            self.assertEqual(rc, 0)
            self.assertEqual(target.read_bytes(), original)


class InstallerTests(unittest.TestCase):
    def _write(self, directory, content):
        target = pathlib.Path(directory) / ".htaccess"
        target.write_text(content, encoding="utf-8")
        return target

    def test_install_status_remove_roundtrip_preserves_unrelated(self):
        original = "# BEGIN WordPress\nRewriteEngine On\nRewriteRule .* index.php [L]\n# END WordPress\n"
        with tempfile.TemporaryDirectory() as td:
            target = self._write(td, original)
            plan = install_mod.install(target, apply=False)
            self.assertIn("DRY RUN", plan)
            self.assertEqual(target.read_text(encoding="utf-8"), original)  # untouched in dry-run

            install_mod.install(target, apply=True)
            after = target.read_text(encoding="utf-8")
            self.assertIn("# BEGIN NAAB GATE", after)
            self.assertIn(original, after)  # unrelated rules preserved verbatim
            self.assertEqual(install_mod.status(target)["installed"], True)

            # second install upgrades/refreshes in place (no duplicate block)
            plan = install_mod.install(target, apply=True)
            self.assertIn("IN PLACE", plan)
            self.assertEqual(target.read_text(encoding="utf-8").count("[CORE]"), 1)

            result = install_mod.remove(target, apply=True)
            self.assertTrue(result["backup"].exists())
            restored = target.read_text(encoding="utf-8")
            self.assertNotIn("NAAB GATE", restored)
            self.assertEqual(restored, original)  # byte-for-byte round-trip

    def test_directory_target_raises_install_error(self):
        # OSError from read/write/backup must surface as InstallError,
        # not a raw traceback (deep-audit fix).
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(install_mod.InstallError):
                install_mod.install(td, apply=True)
            st = install_mod.status(td)
            self.assertFalse(st["installed"])
            self.assertIn("cannot read", st["malformed"] or "")

    def test_malformed_markers_refused(self):
        # Audit rc1 P1 + rc2: every ambiguous marker structure must refuse
        # both install and remove, leaving the file byte-identical.
        # Fixtures below use the canonical uppercase NAAB spelling.
        core_begin = "# BEGIN NAAB GATE 0.1.0-rc.1 [CORE]\n"
        hardening_block = ("# BEGIN NAAB GATE HARDENING (optional companion module)\n"
                           "Options -Indexes\n# END NAAB GATE HARDENING\n")
        bots_begin = "# BEGIN NAAB GATE 0.1.0-rc.1 [OPTIONAL BOTS MODULE (not included by default)]\n"
        bots_block = bots_begin + "# END NAAB GATE 0.1.0-rc.1\n"
        wp_block = ("# BEGIN NAAB GATE WORDPRESS PROFILE (optional compatibility layer)\n"
                    "# END NAAB GATE WORDPRESS PROFILE\n")
        cases = {
            "orphan versioned end": "# END NAAB GATE 0.1.0-rc.1\n",
            "orphan non-versioned end": "# END NAAB GATE RC1\n",
            "unterminated begin": core_begin + "RewriteEngine On\n",
            "begin then hardening end": core_begin + "# END NAAB GATE HARDENING\n",
            "mismatched versions": core_begin + "# END NAAB GATE 9.9.9\n",
            "duplicate core blocks": (core_begin + "# END NAAB GATE 0.1.0-rc.1\n") * 2,
            "duplicate end": core_begin + "# END NAAB GATE 0.1.0-rc.1\n# END NAAB GATE 0.1.0-rc.1\n",
            "nested begin": core_begin + "# BEGIN NAAB GATE 0.1.0-rc.1 [OPTIONAL BOTS MODULE (not included by default)]\n# END NAAB GATE 0.1.0-rc.1\n",
            "unknown begin kind": "# BEGIN NAAB GATE WHATEVER\n# END NAAB GATE WHATEVER\n",
            # FUP-01: duplicate blocks of any managed kind, not just core.
            "duplicate hardening blocks": hardening_block * 2,
            "duplicate bots blocks": bots_block * 2,
            "duplicate wordpress blocks": wp_block * 2,
            # FUP-02: BEGIN markers are exact grammars; trailing garbage refuses.
            "hardening suffix garbage": "# BEGIN NAAB GATE HARDENING_EXTRA\n# END NAAB GATE HARDENING\n",
            "hardening extra token": "# BEGIN NAAB GATE HARDENING (optional companion module) EXTRA\n# END NAAB GATE HARDENING\n",
            "wordpress suffix garbage": "# BEGIN NAAB GATE WORDPRESS PROFILE_EXTRA\n# END NAAB GATE WORDPRESS PROFILE\n",
            "bots label missing qualifier": "# BEGIN NAAB GATE 0.1.0-rc.1 [OPTIONAL BOTS MODULE]\n# END NAAB GATE 0.1.0-rc.1\n",
            "bots label extra token": bots_begin.rstrip("\n") + " EXTRA\n# END NAAB GATE 0.1.0-rc.1\n",
            "core label extra token": core_begin.rstrip("\n") + " EXTRA\n# END NAAB GATE 0.1.0-rc.1\n",
            "core malformed version": "# BEGIN NAAB GATE RC1 [CORE]\n# END NAAB GATE RC1\n",
            # Near-match candidates (final hardening pass): altered spacing,
            # capitalization, indentation, or attached suffixes must fail
            # closed instead of being silently ignored.
            "near-match double-space begin/end": "# BEGIN NAAB  GATE 0.1.0-rc.1 [CORE]\nRewriteEngine On\n# END NAAB  GATE 0.1.0-rc.1\n",
            "near-match lowercase begin/end": "# begin naab gate 0.1.0-rc.1 [CORE]\nRewriteEngine On\n# end naab gate 0.1.0-rc.1\n",
            "near-match GATEfoo begin/end": "# BEGIN NAAB GATEfoo 0.1.0-rc.1 [CORE]\nRewriteEngine On\n# END NAAB GATEfoo 0.1.0-rc.1\n",
            "near-match indented begin/end": "  # BEGIN NAAB GATE 0.1.0-rc.1 [CORE]\nRewriteEngine On\n\t# END NAAB GATE 0.1.0-rc.1\n",
            "near-match valid begin malformed end": core_begin + "# END NAAB  GATE 0.1.0-rc.1\n",
            "near-match malformed begin valid end": "# BEGIN NAAB  GATE 0.1.0-rc.1 [CORE]\n# END NAAB GATE 0.1.0-rc.1\n",
            "near-match tab after GATE": "# BEGIN NAAB GATE\t0.1.0-rc.1 [CORE]\n# END NAAB GATE 0.1.0-rc.1\n",
            "near-match no space after hash": "#BEGIN NAAB GATE 0.1.0-rc.1 [CORE]\n# END NAAB GATE 0.1.0-rc.1\n",
            "near-match attached tokens": "# BEGINNAABGATE 0.1.0-rc.1 [CORE]\n# ENDNAABGATE 0.1.0-rc.1\n",
        }
        for label, content in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as td:
                target = self._write(td, content)
                with self.assertRaises(install_mod.InstallError):
                    install_mod.install(target, apply=True)
                with self.assertRaises(install_mod.InstallError):
                    install_mod.remove(target, apply=True)
                self.assertEqual(target.read_text(encoding="utf-8"), content)
                self.assertEqual(list(pathlib.Path(td).glob("*.naabgate-backup-*")), [])
                st = install_mod.status(target)
                self.assertIsNotNone(st.get("malformed"))
                self.assertFalse(st["installed"])
                self.assertIsNone(st["version"])

    def test_install_remove_roundtrip_byte_exact(self):
        # FUP-03: removal consumes only the one separator blank line the
        # installer inserted at the top; original boundary bytes survive.
        cases = {
            "lf": b"# Existing config\nRewriteEngine On\n",
            "lf no trailing newline": b"# Existing config\nRewriteEngine On",
            "lf leading blank lines": b"\n\n# Existing config\nRewriteEngine On\n",
            "crlf": b"# Existing config\r\nRewriteEngine On\r\n",
            "crlf leading blank lines": b"\r\n\r\n# Existing config\r\nRewriteEngine On\r\n",
            "crlf no trailing newline": b"# Existing config\r\nRewriteEngine On",
        }
        for label, content in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as td:
                target = pathlib.Path(td) / ".htaccess"
                target.write_bytes(content)
                install_mod.install(target, apply=True)
                install_mod.remove(target, apply=True)
                self.assertEqual(target.read_bytes(), content)

    def test_near_match_markers_refuse_dry_run_and_status(self):
        # Reproduced near-matches must refuse even a dry-run install, and
        # status must report malformed (not "not installed").
        cases = [
            "# BEGIN NAAB  GATE 0.1.0-rc.1 [CORE]\n# END NAAB  GATE 0.1.0-rc.1\n",
            "# begin naab gate 0.1.0-rc.1 [CORE]\n# end naab gate 0.1.0-rc.1\n",
            "# BEGIN NAAB GATEfoo 0.1.0-rc.1 [CORE]\n# END NAAB GATEfoo 0.1.0-rc.1\n",
        ]
        for content in cases:
            with self.subTest(content=content.splitlines()[0]), tempfile.TemporaryDirectory() as td:
                target = self._write(td, content)
                with self.assertRaises(install_mod.InstallError):
                    install_mod.install(target, apply=False)
                with self.assertRaises(install_mod.InstallError):
                    install_mod.remove(target, apply=False)
                self.assertEqual(target.read_text(encoding="utf-8"), content)
                self.assertEqual(list(pathlib.Path(td).glob("*.naabgate-backup-*")), [])
                st = install_mod.status(target)
                self.assertFalse(st["installed"])
                self.assertIn("near-match", st["malformed"] or "")

    def test_unrelated_comments_are_not_marker_candidates(self):
        # Ordinary comments must not be treated as managed markers.
        original = ("# BEGIN WordPress\n"
                    "# This site is protected by NaaB Gate\n"
                    "# Begin NAAB\n"
                    "# END of the WordPress section\n"
                    "RewriteEngine On\n")
        with tempfile.TemporaryDirectory() as td:
            target = self._write(td, original)
            self.assertIsNone(install_mod.status(target)["malformed"])
            install_mod.install(target, apply=True)
            self.assertTrue(install_mod.status(target)["installed"])
            install_mod.remove(target, apply=True)
            self.assertEqual(target.read_text(encoding="utf-8"), original)

    def test_optional_blocks_preserved_on_core_remove(self):
        with tempfile.TemporaryDirectory() as td:
            target = self._write(td, "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n")
            install_mod.install(target, apply=True)
            hardening = (ROOT / "dist" / "apache" / "hardening.htaccess.optional").read_text(encoding="utf-8")
            with open(target, "a", encoding="utf-8") as fh:
                fh.write("\n" + hardening)
            install_mod.remove(target, apply=True)
            after = target.read_text(encoding="utf-8")
            self.assertNotIn("[CORE]", after)
            self.assertIn("# BEGIN NAAB GATE HARDENING", after)
            self.assertIn("# END NAAB GATE HARDENING", after)

    def test_bom_refused_fail_closed(self):
        # Apache itself 500s on BOM-prefixed .htaccess; installer must refuse
        # without modifying the file or creating a backup (rc2 P1).
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            original = b"\xef\xbb\xbf# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n"
            target.write_bytes(original)
            with self.assertRaises(install_mod.InstallError):
                install_mod.install(target, apply=True)
            with self.assertRaises(install_mod.InstallError):
                install_mod.remove(target, apply=True)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(list(pathlib.Path(td).glob("*.naabgate-backup-*")), [])
            st = install_mod.status(target)
            self.assertFalse(st["installed"])
            self.assertIn("BOM", st["malformed"] or "")

    def test_mixed_line_endings_refused_fail_closed(self):
        # Final-audit finding: a file mixing LF/CRLF (or lone CR) cannot be
        # round-tripped byte-exactly, so install/remove must refuse without
        # modifying the file or creating a backup.
        for original in (b"# WP\nRewriteEngine On\r\n", b"# WP\rRewriteEngine On\r"):
            with self.subTest(original=original[:12]):
                with tempfile.TemporaryDirectory() as td:
                    target = pathlib.Path(td) / ".htaccess"
                    target.write_bytes(original)
                    with self.assertRaises(install_mod.InstallError):
                        install_mod.install(target, apply=True)
                    with self.assertRaises(install_mod.InstallError):
                        install_mod.remove(target, apply=True)
                    self.assertEqual(target.read_bytes(), original)
                    self.assertEqual(list(pathlib.Path(td).glob("*.naabgate-backup-*")), [])
                    st = install_mod.status(target)
                    self.assertIn("mixes line endings", st["malformed"] or "")

    def test_naab_spelling_block_recognized_and_removable(self):
        # Canonical uppercase NAAB markers (the generated spelling): status
        # must recognize them, install must upgrade in place (preserving
        # position after the WordPress lines), and remove must work.
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            target.write_bytes(
                b"# WP\nRewriteEngine On\n"
                b"# BEGIN NAAB GATE 1.0.0 [CORE]\nRewriteEngine On\n# END NAAB GATE 1.0.0\n")
            st = install_mod.status(target)
            self.assertTrue(st["installed"])
            self.assertEqual(st["version"], "1.0.0")
            plan = install_mod.install(target, apply=True)
            self.assertIn("1.0.0 ->", plan)
            upgraded = target.read_bytes()
            self.assertTrue(upgraded.startswith(b"# WP\nRewriteEngine On\n# BEGIN NAAB GATE"))
            self.assertEqual(upgraded.count(b"[CORE]"), 1)
            install_mod.remove(target, apply=True)
            self.assertEqual(target.read_bytes(), b"# WP\nRewriteEngine On\n")

    def test_intermediate_mixed_case_spelling_refused(self):
        # Markers written with the intermediate mixed-case brand spelling
        # are near-match candidates: the strict grammar refuses them
        # fail-closed (status malformed, remove raises, file unchanged).
        for begin_brand, end_brand in (("NaaB", "NAAB"), ("NAAB", "NaaB"), ("NaaB", "NaaB")):
            with self.subTest(begin=begin_brand, end=end_brand):
                text = (f"# BEGIN {begin_brand} GATE 1.0.0 [CORE]\nRewriteEngine On\n"
                        f"# END {end_brand} GATE 1.0.0\n")
                with tempfile.TemporaryDirectory() as td:
                    target = pathlib.Path(td) / ".htaccess"
                    target.write_text(text, encoding="utf-8")
                    st = install_mod.status(target)
                    self.assertFalse(st["installed"])
                    self.assertIn("exact supported format", st["malformed"] or "")
                    with self.assertRaises(install_mod.InstallError):
                        install_mod.remove(target, apply=True)
                    self.assertEqual(target.read_text(encoding="utf-8"), text)

    def test_missing_companion_fails_build(self):
        # Audit rc1 P2: build/--check must fail closed when a required
        # companion source is missing (no stale dist artifact accepted).
        self.assertEqual(build_mod.missing_companions(), [])
        with tempfile.TemporaryDirectory() as td:
            fake_root = pathlib.Path(td)
            self.assertEqual(len(build_mod.missing_companions(fake_root)), len(build_mod.COMPANIONS))
            dest = fake_root / "repo"
            shutil.copytree(
                ROOT, dest,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
            (dest / "rules" / "apache" / "hardening.htaccess").unlink()
            proc = subprocess.run(
                [sys.executable, str(dest / "scripts" / "build.py"), "--check"],
                capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_conflict_markers_case_insensitive(self):
        with tempfile.TemporaryDirectory() as td:
            target = self._write(td, "# begin 8g firewall\nRewriteEngine On\n")
            st = install_mod.status(target)
            self.assertTrue(any("8G" in w for w in st["warnings"]), st["warnings"])

    def test_corrupt_core_source_refuses_without_backup_or_write(self):
        with tempfile.TemporaryDirectory() as td:
            fake_src = pathlib.Path(td) / "bad.htaccess"
            fake_src.write_text("# corrupt without markers\n", encoding="utf-8")
            target = pathlib.Path(td) / ".htaccess"
            original = b"# WP\nRewriteEngine On\n"
            target.write_bytes(original)
            old_src = install_mod.CORE_BLOCK_SOURCE
            install_mod.CORE_BLOCK_SOURCE = fake_src
            try:
                with self.assertRaises(install_mod.InstallError):
                    install_mod.install(target, apply=True)
            finally:
                install_mod.CORE_BLOCK_SOURCE = old_src
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(list(pathlib.Path(td).glob("*.naabgate-backup-*")), [])

    def test_atomic_write_leaves_no_temp_files_and_sets_mode(self):
        import stat
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            install_mod.install(target, apply=True)
            self.assertEqual([p.name for p in pathlib.Path(td).iterdir()], [".htaccess"])
            if sys.platform != "win32":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    def test_atomic_write_temp_prefix_matches_ht_deny(self):
        # If a crash interrupts _write() on Apache, a temp file starting with
        # ".ht" stays protected by Apache's default <FilesMatch "^\.ht"> deny.
        from unittest import mock
        captured = {}
        real_mkstemp = install_mod.tempfile.mkstemp

        def spy_mkstemp(*args, **kwargs):
            captured["prefix"] = kwargs.get("prefix", "")
            return real_mkstemp(*args, **kwargs)

        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            with mock.patch.object(install_mod.tempfile, "mkstemp", side_effect=spy_mkstemp):
                install_mod.install(target, apply=True)
        self.assertTrue(captured["prefix"].startswith(".ht"), captured)

    def test_crlf_preserved(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            target.write_bytes(b"# WP\r\nRewriteEngine On\r\n")
            install_mod.install(target, apply=True)
            raw = target.read_bytes()
            self.assertIn(b"\r\n", raw)
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))


class ReleasePackageTests(unittest.TestCase):
    def test_package_files_exist_and_cover_user_docs(self):
        # Final-audit finding: the release archive once shipped without the
        # Nginx configs, and later without the simple guides / Nginx user
        # docs. Every listed source must exist, and the beginner + Nginx
        # guides linked from the README must be in the archive.
        for rel in pkg_mod.PACKAGE_FILES:
            self.assertTrue((ROOT / rel).exists(), rel)
            self.assertFalse(pkg_mod.has_symlink_component(rel), rel)
        for rel in ("docs/en/simple-guide.md", "docs/en/nginx.md",
                    "docs/fa/simple-guide.md", "docs/fa/nginx.md",
                    "dist/nginx/naab-gate-maps.conf"):
            self.assertIn(rel, pkg_mod.PACKAGE_FILES)


if __name__ == "__main__":
    unittest.main()
