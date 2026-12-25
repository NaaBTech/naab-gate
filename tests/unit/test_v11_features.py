"""Unit tests for v1.1 architecture improvements:
  - Execution modes & structured logging markers in generated Apache/Nginx configs
  - User-managed Nginx exclusion schema validation & deterministic compiler
  - Automated Nginx installer (brace/comment/quote parser, rollback, idempotency)
  - Independent rule quality evaluation metrics math
  - Metadata consistency validator
  - Deterministic fuzzing & regex safety checks
"""
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "fuzz"))
sys.path.insert(0, str(ROOT / "tests" / "security"))

import build as build_mod  # noqa: E402
import check_regex_safety as rx_mod  # noqa: E402
import evaluate_rules as eval_mod  # noqa: E402
import fuzz_rules as fuzz_mod  # noqa: E402
import install_nginx as ng_inst  # noqa: E402
import nginx_exclusions as ng_excl  # noqa: E402
import validate_metadata as meta_mod  # noqa: E402


class ExecutionModesAndLoggingTests(unittest.TestCase):
    def test_apache_modes_and_metadata_markers(self):
        core = (ROOT / "dist" / "apache" / ".htaccess").read_text(encoding="utf-8")
        self.assertIn("NAAB_GATE_MODE", core)
        self.assertIn("E=NAAB_GATE_DECISION:would_block", core)
        self.assertIn("E=NAAB_GATE_DECISION:blocked", core)
        self.assertIn("E=NAAB_GATE_DECISION:disabled", core)
        self.assertIn("E=NAAB_GATE_SEVERITY:", core)
        self.assertIn("E=NAAB_GATE_CONFIDENCE:", core)
        self.assertIn("E=NAAB_GATE_CATEGORY:", core)
        # Rule lines must NOT carry [F] directly (enforcement happens at the single gate).
        for ln in core.splitlines():
            if "E=NAAB_GATE_RULE:NG-" in ln:
                self.assertNotIn("[F,", ln, ln)
                self.assertNotIn(",F,", ln, ln)
        # NG-027 must keep [NC].
        ng027 = [ln for ln in core.splitlines() if "E=NAAB_GATE_RULE:NG-027" in ln]
        self.assertEqual(len(ng027), 1)
        self.assertIn("[NC,", ng027[0])

    def test_nginx_modes_and_metadata_markers(self):
        server = (ROOT / "dist" / "nginx" / "naab-gate-server.conf").read_text(encoding="utf-8")
        mode = (ROOT / "dist" / "nginx" / "naab-gate-mode.conf").read_text(encoding="utf-8")
        self.assertIn('default "blocking";', mode)
        self.assertIn('set $naab_decision "would_block";', server)
        self.assertIn('set $naab_decision "blocked";', server)
        self.assertIn('set $naab_decision "disabled";', server)
        self.assertIn('set $naab_log "1";', server)
        # Only one return 403 gate at the bottom, never inside individual rules.
        self.assertEqual(server.count("return 403;"), 1)

    def test_logging_configs_redact_secrets(self):
        ap_log = (ROOT / "dist" / "apache" / "naab-gate-logging.conf").read_text(encoding="utf-8")
        ng_log = (ROOT / "dist" / "nginx" / "naab-gate-logging.conf").read_text(encoding="utf-8")
        ap_active = "\n".join(
            ln for ln in ap_log.splitlines() if not ln.lstrip().startswith("#")
        )
        ng_active = "\n".join(
            ln for ln in ng_log.splitlines() if not ln.lstrip().startswith("#")
        )
        # Active directives must not log query strings, cookies, or Authorization headers.
        self.assertNotIn("%q", ap_active)
        self.assertNotIn("%{Cookie}i", ap_active)
        self.assertNotIn("%{Authorization}i", ap_active)
        self.assertIn("naabgate_json", ap_active)
        self.assertIn("escape=json", ng_active)
        self.assertNotIn("$args", ng_active)
        self.assertNotIn("$http_cookie", ng_active)
        self.assertNotIn("$http_authorization", ng_active)


class NginxExclusionsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reg = build_mod.load_registry()
        cls.rules = cls.reg["rules"]
        cls.valid_ids = {r["id"] for r in cls.rules}

    def test_default_exclusions_file_is_valid_and_empty(self):
        data = ng_excl.load_json(ng_excl.DEFAULT_CONFIG)
        self.assertEqual(ng_excl.validate_exclusions(data, self.valid_ids), [])
        self.assertEqual(data["exclusions"], [])

    def test_rejects_invalid_entries(self):
        bad_cases = [
            {"schema_version": 2, "exclusions": []},
            {"schema_version": 1, "exclusions": [{"rule": "NG-999", "reason": "unknown"}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "reason": ""}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "hosts": ["bad host!"], "reason": "x"}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "methods": ["TRACE"], "reason": "x"}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "path_prefix": "/a/../b", "reason": "x"}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "path_prefix": "no-slash", "reason": "x"}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "path_prefix": "/x;evil", "reason": "x"}]},
            {"schema_version": 1, "exclusions": [{"rule": "NG-003", "extra": 1, "reason": "x"}]},
        ]
        for cfg in bad_cases:
            with self.subTest(cfg=cfg):
                self.assertTrue(ng_excl.validate_exclusions(cfg, self.valid_ids))

    def test_renders_scoped_map_deterministically_with_boundary(self):
        cfg = {
            "schema_version": 1,
            "exclusions": [{
                "rule": "NG-003",
                "hosts": ["Example.COM"],
                "methods": ["get"],
                "path_prefix": "/search",
                "reason": "allow literal union select in search",
            }],
        }
        self.assertEqual(ng_excl.validate_exclusions(cfg, self.valid_ids), [])
        out1 = ng_excl.render_exclusions_maps(self.rules, cfg, "1.0.0")
        out2 = ng_excl.render_exclusions_maps(self.rules, cfg, "1.0.0")
        self.assertEqual(out1, out2)
        self.assertIn(r"(?i:(?:example\.com\.?)\|(?:GET))\|/search(?:/.*|$)", out1)
        self.assertIn("map \"$server_name|$request_method|$uri\" $naab_excl_ng003 {", out1)
        # Verify compiled exclusion regex matches /search, /search/, /search/results,
        # and does NOT match /search-admin, wrong host, or wrong method.
        import re as _re
        pat = ng_excl._entry_to_map_pattern(cfg["exclusions"][0])
        self.assertTrue(pat.startswith("~^"))
        rx = _re.compile(pat[1:])  # host/method (?i:...), path case-sensitive
        self.assertIsNotNone(rx.search("example.com|GET|/search"))
        self.assertIsNotNone(rx.search("example.com|GET|/search/"))
        self.assertIsNotNone(rx.search("example.com|GET|/search/results"))
        self.assertIsNone(rx.search("example.com|GET|/search-admin"))
        self.assertIsNone(rx.search("other.example|GET|/search/results"))
        self.assertIsNone(rx.search("example.com|POST|/search/results"))

    def test_multiple_simultaneous_exclusions_isolated(self):
        cfg = {
            "schema_version": 1,
            "exclusions": [
                {"rule": "NG-003", "hosts": ["a.example"], "methods": ["GET"], "path_prefix": "/search", "reason": "r1"},
                {"rule": "NG-003", "hosts": ["b.example"], "methods": ["POST"], "path_prefix": "/api/", "reason": "r2"},
                {"rule": "NG-007", "path_prefix": "/docs", "reason": "r3"},
            ],
        }
        self.assertEqual(ng_excl.validate_exclusions(cfg, self.valid_ids), [])
        out = ng_excl.render_exclusions_maps(self.rules, cfg, "1.0.0")
        self.assertIn("# r1", out)
        self.assertIn("# r2", out)
        self.assertIn("# r3", out)
        # Unrelated rules still emit default-only maps.
        self.assertIn('map "$server_name|$request_method|$uri" $naab_excl_ng001 {\n    default "";\n}', out)


class NginxInstallerTests(unittest.TestCase):
    SAMPLE_CONF = (
        "events { worker_connections 16; }\n"
        "# comment with { fake brace\n"
        "http {\n"
        "    server {\n"
        "        listen 8080;\n"
        "        server_name example.com;\n"
        '        location / { return 200 "ok }"; }\n'
        "    }\n"
        "}\n"
    )

    def _make_mock_nginx(self, directory, fail_test=False):
        script = pathlib.Path(directory) / ("mock_nginx.cmd" if sys.platform == "win32" else "mock_nginx.sh")
        if sys.platform == "win32":
            # Python helper invoked directly via shebang won't work on Windows; skip mock test binary exec.
            return None
        rc = "1" if fail_test else "0"
        script.write_text(f"#!/bin/sh\necho 'mock nginx {rc}' >&2\nexit {rc}\n", encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        return str(script)

    def test_brace_parser_handles_comments_and_quotes(self):
        http_blocks = ng_inst.find_top_level_blocks(self.SAMPLE_CONF, "http")
        srv_blocks = ng_inst.find_top_level_blocks(self.SAMPLE_CONF, "server")
        self.assertEqual(len(http_blocks), 1)
        self.assertEqual(len(srv_blocks), 1)
        self.assertEqual(self.SAMPLE_CONF[http_blocks[0][1]], "}")
        self.assertEqual(self.SAMPLE_CONF[srv_blocks[0][1]], "}")

    def test_install_dry_run_apply_status_remove_roundtrip(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            conf = td / "nginx.conf"
            conf.write_bytes(self.SAMPLE_CONF.encode("utf-8"))
            idir = td / "naab-gate"

            with mock.patch.object(ng_inst, "find_nginx_binary", return_value=None):
                plan = ng_inst.install_nginx(conf, install_dir=idir, apply=False)
                self.assertIn("DRY RUN", plan)
                self.assertEqual(conf.read_text(encoding="utf-8"), self.SAMPLE_CONF)
                self.assertFalse(idir.exists())

                ng_inst.install_nginx(
                    conf, install_dir=idir, with_bots=True, with_hardening=True,
                    with_logging=True, apply=True)
                installed_text = conf.read_text(encoding="utf-8")
                # HTTP include block (maps + log_format) must appear BEFORE server {}.
                self.assertLess(installed_text.index("naab-gate-logging.conf"), installed_text.index("server {"))
                st = ng_inst.status_nginx(conf)
                self.assertTrue(st["http_installed"])
                self.assertTrue(st["server_installed"])
                self.assertIsNone(st["malformed"])

                # Duplicate install must refuse.
                with self.assertRaises(ng_inst.NginxInstallError):
                    ng_inst.install_nginx(conf, install_dir=idir, apply=True)

                # Remove restores exact original bytes.
                ng_inst.remove_nginx(conf, apply=True)
                self.assertEqual(conf.read_text(encoding="utf-8"), self.SAMPLE_CONF)

    def test_bom_and_mixed_eol_and_malformed_markers_refused(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            for name, raw in [
                ("bom", b"\xef\xbb\xbfhttp {}\n"),
                ("mixed", b"http {\r\n}\n"),
                ("orphan", b"# END NAAB GATE NGINX 1.0.0\nhttp {}\n"),
                ("nested", b"# BEGIN NAAB GATE NGINX 1.0.0 [HTTP]\n# BEGIN NAAB GATE NGINX 1.0.0 [SERVER]\n# END NAAB GATE NGINX 1.0.0\n"),
            ]:
                with self.subTest(name=name):
                    p = td / f"{name}.conf"
                    p.write_bytes(raw)
                    with self.assertRaises(ng_inst.NginxInstallError):
                        ng_inst.install_nginx(p, install_dir=td / "out", apply=True)
                    self.assertEqual(p.read_bytes(), raw)

    def test_rollback_on_failed_nginx_test(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            conf = td / "nginx.conf"
            conf.write_text(self.SAMPLE_CONF, encoding="utf-8")
            idir = td / "naab-gate"
            from unittest import mock
            with mock.patch.object(ng_inst, "find_nginx_binary", return_value="/fake/nginx"):
                with mock.patch.object(ng_inst, "_run_nginx_test", return_value=(False, "syntax error")):
                    with mock.patch.object(ng_inst, "_run_nginx_reload") as reload_mock:
                        with self.assertRaises(ng_inst.NginxInstallError):
                            ng_inst.install_nginx(conf, install_dir=idir, apply=True, reload_nginx=True)
                        reload_mock.assert_not_called()
            self.assertEqual(conf.read_text(encoding="utf-8"), self.SAMPLE_CONF)
            self.assertFalse(idir.exists())

    def test_detect_duplicates_ignores_comments(self):
        conf = "# see naab-gate-maps.conf for docs\nhttp { server { listen 80; } }\n"
        self.assertEqual(ng_inst._detect_duplicates(conf), [])
        active = "http {\n    include /etc/nginx/naab-gate-maps.conf;\n}\n"
        self.assertEqual(ng_inst._detect_duplicates(active), ["naab-gate-maps.conf"])

    def test_invalid_log_path_and_missing_conf_refused(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            with self.assertRaises(ng_inst.NginxInstallError):
                ng_inst.install_nginx(td / "does-not-exist.conf", install_dir=td / "out", apply=True)
            conf = td / "nginx.conf"
            conf.write_text(self.SAMPLE_CONF, encoding="utf-8")
            for bad in ("/var/log/a;evil.log", "/var/log/a b.log", "/var/log/a\n.log", "/var/log/$x.log"):
                with self.subTest(log_path=bad):
                    with self.assertRaises(ng_inst.NginxInstallError):
                        ng_inst.install_nginx(
                            conf, install_dir=td / "out", with_logging=True,
                            log_path=bad, apply=True)

    def test_separate_server_conf_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            http_conf = td / "custom-nginx.conf"
            srv_conf = td / "sites" / "example.conf"
            srv_conf.parent.mkdir()
            orig_http = "events { worker_connections 16; }\nhttp {\n    include sites/*.conf;\n}\n"
            orig_srv = "server {\n    listen 8080;\n    server_name example.com;\n    location / { return 200 'ok'; }\n}\n"
            http_conf.write_text(orig_http, encoding="utf-8")
            srv_conf.write_text(orig_srv, encoding="utf-8")
            idir = td / "naab-gate"

            from unittest import mock
            with mock.patch.object(ng_inst, "find_nginx_binary", return_value="/fake/nginx"):
                with mock.patch.object(ng_inst, "_run_nginx_test", return_value=(False, "bad")):
                    with self.assertRaises(ng_inst.NginxInstallError):
                        ng_inst.install_nginx(http_conf, server_conf=srv_conf, install_dir=idir, apply=True)
            self.assertEqual(http_conf.read_text(encoding="utf-8"), orig_http)
            self.assertEqual(srv_conf.read_text(encoding="utf-8"), orig_srv)
            self.assertFalse(idir.exists())

            # Now succeed (mock binary so unit test stays host-independent), verify status, then remove byte-exact.
            with mock.patch.object(ng_inst, "find_nginx_binary", return_value=None):
                ng_inst.install_nginx(http_conf, server_conf=srv_conf, install_dir=idir, apply=True)
                st = ng_inst.status_nginx(http_conf, server_conf=srv_conf)
                self.assertTrue(st["http_installed"] and st["server_installed"])
                ng_inst.remove_nginx(http_conf, server_conf=srv_conf, apply=True)
            self.assertEqual(http_conf.read_text(encoding="utf-8"), orig_http)
            self.assertEqual(srv_conf.read_text(encoding="utf-8"), orig_srv)

    def test_symlink_atomic_write_preserves_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            real = td / "real.conf"
            real.write_text("old\n", encoding="utf-8")
            os.chmod(real, 0o640)
            link = td / "link.conf"
            try:
                link.symlink_to(real)
            except OSError:
                self.skipTest("symlinks require privilege on this OS")
            ng_inst._write_atomic(link, "new\n", "\n")
            self.assertTrue(link.is_symlink())
            self.assertEqual(real.read_text(encoding="utf-8"), "new\n")
            if sys.platform != "win32":
                self.assertEqual(stat.S_IMODE(real.stat().st_mode), 0o640)

    def test_posix_readonly_dir_refuses_cleanly(self):
        if sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("POSIX non-root permission test only")
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ro_dir = td / "ro"
            ro_dir.mkdir()
            conf = ro_dir / "nginx.conf"
            conf.write_text(self.SAMPLE_CONF, encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(ng_inst.NginxInstallError):
                    ng_inst.install_nginx(conf, install_dir=td / "out", apply=True)
                self.assertEqual(conf.read_text(encoding="utf-8"), self.SAMPLE_CONF)
            finally:
                os.chmod(ro_dir, 0o755)

    def test_apache_skip_short_circuit_math(self):
        htaccess = (ROOT / "dist" / "apache" / ".htaccess").read_text(encoding="utf-8")
        # 30 core rules + 2 enforcement gates = S=32 on disabled guard.
        self.assertIn("E=NAAB_GATE_DECISION:disabled,E=NAAB_GATE_MODE:disabled,S=32]", htaccess)
        # First rule skips remaining 28 rules to land on monitor gate.
        self.assertIn("E=NAAB_GATE_CATEGORY:malformed-request,S=29]", htaccess)
        # Redundant per-rule disabled checks are eliminated.
        self.assertEqual(htaccess.count("RewriteCond %{ENV:NAAB_GATE_DISABLE} !^1$"), 0)
        self.assertEqual(htaccess.count("RewriteCond %{ENV:NAAB_GATE_MODE} !^disabled$ [NC]"), 0)


class QualitySecurityAndMetadataTests(unittest.TestCase):
    def test_independent_evaluation_zero_fp_and_exact_math(self):
        report = eval_mod.evaluate()
        self.assertEqual(report["fp"], 0, report["fp_examples"])
        self.assertEqual(report["tp"] + report["fn"], report["malicious_cases"])
        self.assertEqual(report["tn"] + report["fp"], report["benign_cases"])
        self.assertEqual(report["precision"], 1.0)
        self.assertEqual(report["fpr"], 0.0)
        self.assertEqual(report["tp"], 80)
        self.assertEqual(report["fn"], 0)
        self.assertEqual(report["fn_examples"], [])
        tp_by_id = {e["id"]: e["rule_ids"] for e in report["tp_examples"]}
        self.assertIn("NG-003", tp_by_id["MAL-012"])
        self.assertGreaterEqual(report["recall"], 0.95)

    def test_metadata_consistency_passes_and_rejects_bad_tag(self):
        ver, errors = meta_mod.validate()
        self.assertEqual(errors, [])
        _, tag_errors = meta_mod.validate(tag="v9.9.9")
        self.assertTrue(tag_errors)

    def test_fuzz_is_deterministic(self):
        r1 = fuzz_mod.run_fuzz(seed=123, iterations=150, budget_ms=50.0)
        r2 = fuzz_mod.run_fuzz(seed=123, iterations=150, budget_ms=50.0)
        self.assertEqual(r1["total_hits"], r2["total_hits"])
        self.assertEqual(r1["top_rules"], r2["top_rules"])
        self.assertEqual(r1["slow_cases"], [])

    def test_regex_safety_passes(self):
        self.assertEqual(rx_mod.main(["--budget-ms", "50"]), 0)


if __name__ == "__main__":
    unittest.main()
