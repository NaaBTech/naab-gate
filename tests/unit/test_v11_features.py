"""Unit tests for v1.1 architecture improvements:
  - Execution modes & structured logging markers in generated Apache/Nginx configs
  - User-managed Nginx exclusion schema validation & deterministic compiler
  - Automated Nginx installer (brace/comment/quote parser, rollback, idempotency)
  - Independent rule quality evaluation metrics math
  - Metadata consistency validator
  - Deterministic fuzzing & regex safety checks
"""
import json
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
        self.assertIn(r"(?:example\.com)\|(?:GET)\|/search(?:/|$)", out1)
        self.assertIn("map \"$host|$request_method|$uri\" $naab_excl_ng003 {", out1)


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
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            conf = td / "nginx.conf"
            conf.write_bytes(self.SAMPLE_CONF.encode("utf-8"))
            idir = td / "naab-gate"

            plan = ng_inst.install_nginx(conf, install_dir=idir, apply=False)
            self.assertIn("DRY RUN", plan)
            self.assertEqual(conf.read_text(encoding="utf-8"), self.SAMPLE_CONF)
            self.assertFalse(idir.exists())

            ng_inst.install_nginx(
                conf, install_dir=idir, with_bots=True, with_hardening=True,
                with_logging=True, apply=True)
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
                    with self.assertRaises(ng_inst.NginxInstallError):
                        ng_inst.install_nginx(conf, install_dir=idir, apply=True)
            self.assertEqual(conf.read_text(encoding="utf-8"), self.SAMPLE_CONF)
            self.assertFalse(idir.exists())


class QualitySecurityAndMetadataTests(unittest.TestCase):
    def test_independent_evaluation_zero_fp_and_exact_math(self):
        report = eval_mod.evaluate()
        self.assertEqual(report["fp"], 0, report["fp_examples"])
        self.assertEqual(report["tp"] + report["fn"], report["malicious_cases"])
        self.assertEqual(report["tn"] + report["fp"], report["benign_cases"])
        self.assertEqual(report["precision"], 1.0)
        self.assertEqual(report["fpr"], 0.0)
        self.assertGreaterEqual(report["recall"], 0.9)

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
