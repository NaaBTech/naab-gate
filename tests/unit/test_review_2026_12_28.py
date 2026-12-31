"""Regression tests for the 2026-12-28 deep-review fixes (1.1.2)."""
import json
import pathlib
import re
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "soak"))

import build as build_mod  # noqa: E402
import evaluate_rules  # noqa: E402
import install as ap_inst  # noqa: E402
import install_nginx as ng_inst  # noqa: E402
import nginx_exclusions as ng_excl  # noqa: E402
import package_release as pkg_mod  # noqa: E402
import validate_metadata as vm_mod  # noqa: E402
import soak_test  # noqa: E402

REG = json.loads((ROOT / "rules/registry/rules.json").read_text(encoding="utf-8"))
RULES = {r["id"]: r for r in REG["rules"]}


def matches(rule_id, subject):
    pat = build_mod.effective_pattern(RULES[rule_id])
    return re.search(pat, subject, re.IGNORECASE | re.ASCII) is not None


class EncodedBoundaryTests(unittest.TestCase):
    def test_encoded_punctuation_before_keyword_is_boundary(self):
        for rid, subj in (("NG-003", "id=%28union%20select%201"),
                          ("NG-003", "id=%27union%20select%201"),
                          ("NG-011", "x=%28eval%281%29"),
                          ("NG-002", "f=%3a..%2fsecret")):
            self.assertTrue(matches(rid, subj), subj)

    def test_encoded_letter_after_keyword_is_not_boundary(self):
        self.assertFalse(matches("NG-003", "id=1 union select%61"))
        self.assertFalse(matches("NG-010", "x=$_GET%61"))
        self.assertTrue(matches("NG-003", "id=1 union select%20"))

    def test_class_parser_edges(self):
        for pat, good, bad in ((r"[]a]", "]", "b"),
                               (r"[\x41-\x5a]", "%42", "%60"),
                               (r"[a^]", "^", "b")):
            rx = re.compile("^" + build_mod.expand_encoded(pat) + "$",
                            re.IGNORECASE | re.ASCII)
            self.assertTrue(rx.match(good), pat)
            self.assertFalse(rx.match(bad), pat)

    def test_validate_rejects_engine_divergence(self):
        for pat in (r"x=${y}", r"x=$1", r"x=%{ENV:x}", r"(a)\1"):
            reg = json.loads(json.dumps(REG))
            reg["rules"][0]["pattern"] = pat
            errors = build_mod.validate(reg)
            self.assertTrue(any("interpolation" in e or "backreference" in e
                                for e in errors), (pat, errors))


class RuleCoverageTests(unittest.TestCase):
    def test_ng001_textarea_crlf_not_blocked(self):
        self.assertFalse(matches("NG-001", "message=Hello%0d%0aWorld"))
        self.assertTrue(matches("NG-001", "next=%0d%0a%0d%0aInjected"))
        self.assertTrue(matches("NG-001", "x=%0a%0dLocation:evil"))
        self.assertTrue(matches("NG-103", "x=%0a%0dLocation:evil"))

    def test_sql_variants(self):
        for subj in ("id=1 intersect select 1", "id=1 except select 1",
                     "id=1;drop table users", "id=(select password from users)",
                     "id=1 or 1--", "id=admin'--", "id=1 or true--",
                     "id=1 or \"a\"=\"a\"", "id=1 or exists(select 1)",
                     "id=1 or 1 between 0 and 2",
                     "id=1 or (((((1=1)))))"):
            rid = "NG-003" if any(k in subj for k in
                                  ("intersect", "except", "drop table",
                                   "id=(select")) else "NG-006"
            self.assertTrue(matches(rid, subj), subj)
        self.assertTrue(matches("NG-004", "id=1;waitfor time '0:0:5'"))
        self.assertTrue(matches("NG-005", "id=extractvalue(1,concat(0x7e,version()))"))
        self.assertFalse(matches("NG-006", "q=admin%27s+guide+and+%27tips%27"))

    def test_xss_and_scheme_variants(self):
        self.assertTrue(matches("NG-009", 'x=<svg title="a;b" onload=alert(1)>'))
        self.assertTrue(matches("NG-009", "x=<svg title='a>b' onload=alert(1)>"))
        for subj in ("next=data%09:text/html;base64,PHNjcmlwdD4=",
                     "next=%01javascript:alert(1)",
                     "next=&#106;avascript:alert(1)",
                     "next=jav&#09;ascript:alert(1)"):
            self.assertTrue(matches("NG-008", subj), subj)

    def test_code_injection_and_wrappers(self):
        for subj in ("x=file_get_contents(/etc/passwd)", "x=readfile(/etc/passwd)",
                     "x=call_user_func_array(system,id)", "x=parse_str(a=b)"):
            self.assertTrue(matches("NG-011", subj), subj)
        for subj in ("f=file:///etc/passwd", "f=compress.zlib://x",
                     "f=data%0a:text/html;base64,PHNjcmlwdD4="):
            self.assertTrue(matches("NG-012", subj), subj)
        self.assertFalse(matches(
            "NG-012", "img=data:image/png;base64,iVBORw0KGgo="))

    def test_sensitive_files_and_windows_terminators(self):
        for rid, subj in (("NG-018", "/.env..."), ("NG-018", "/.env::$DATA"),
                          ("NG-019", "/.aws/credentials"),
                          ("NG-019", "/.ssh/id_rsa"),
                          ("NG-019", "/.npmrc"), ("NG-020", "/.htaccess.txt"),
                          ("NG-021", "/backup2024.zip"),
                          ("NG-021", "/backup-site.zip"),
                          ("NG-022", "/web.config"), ("NG-022", "/server.key"),
                          ("NG-022", "/error.log"), ("NG-022", "/file.txt~"),
                          ("NG-013", "f=.aws/credentials"),
                          ("NG-013", "f=web.config"),
                          ("NG-013", "f=proc/self/environ")):
            self.assertTrue(matches(rid, subj), subj)
        for rid, subj in (("NG-021", "/downloads/release-1.2.zip"),
                          ("NG-021", "/downloads/backup-plugin.zip"),
                          ("NG-019", "/.well-known/security.txt"),
                          ("NG-022", "/id_rsa.pub")):
            self.assertFalse(matches(rid, subj), subj)

    def test_path_signatures_ng027(self):
        for subj in ("/x/or+1=1--", "/x/javascript:alert(1)",
                     "/x/;id", "/x/|id", "/x/$_GET", "/x/php://filter/convert.base64-encode/resource=index"):
            self.assertTrue(matches("NG-027", subj), subj)
        self.assertFalse(matches("NG-027", "/blog/hello-world;jsessionid=abc"))
        self.assertFalse(matches("NG-027", "/products/red-shoes"))

    def test_shell_variants_ng030(self):
        for subj in ("x=;python3 -c id", "x=;php8.2 -r id", "x=;{ id;}",
                     "x=;( id)", "x=;/usr/local/bin/id", "x=;sudo id",
                     "x=;timeout 5 id", "x=;FOO=bar id", "x=;${IFS}id",
                     "x=;$IFS$9id", "x=;2>/dev/null id", "x=;xargs id",
                     "x=;busybox id", "x=%26dir", "x=%26net+user",
                     "x=;certutil -urlcache", "x=;pwsh -c id"):
            self.assertTrue(matches("NG-030", subj), subj)
        self.assertFalse(matches(
            "NG-030", "img=data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="))
        self.assertFalse(matches(
            "NG-030", "img=data:image/jpeg;base64%2ciVBORw0KGgo="))
        # Raster data-URI exemption must not allow arbitrary commands after image/<type>.
        for bypass in ("x=image/png;whoami", "x=image/png|id",
                       "x=data:image/png;cat+/etc/passwd", "x=image/png%26id",
                       "x=image/png;base64+/etc/passwd",
                       "img=data:image/png;base64,iVBOR;whoami"):
            self.assertTrue(matches("NG-030", bypass), bypass)
        # NG-003 verb/object pairing and NG-013 id_rsa.pub parity with NG-022.
        self.assertFalse(matches("NG-003", "q=read+a+book;+update+from+yesterday"))
        for sql in ("id=1;DROP+TABLE+users", "id=1;INSERT+INTO+users",
                    "id=1;DELETE+FROM+users", "id=1;ALTER+TABLE+users",
                    "id=1;TRUNCATE+TABLE+logs"):
            self.assertTrue(matches("NG-003", sql), sql)
        self.assertFalse(matches("NG-013", "file=id_rsa.pub"))
        self.assertTrue(matches("NG-013", "file=id_rsa"))


class NginxSplitterTests(unittest.TestCase):
    def test_split_or_equivalence_and_line_limit(self):
        maps = (ROOT / "dist/nginx/naab-gate-maps.conf").read_text(encoding="utf-8")
        self.assertLessEqual(max(len(line) for line in maps.splitlines()), 3400)
        for rule in REG["rules"]:
            pat = build_mod.effective_pattern(rule)
            parts = build_mod.split_pattern_for_nginx(pat)
            full = re.compile(pat, re.IGNORECASE | re.ASCII)
            part_rx = [re.compile(p, re.IGNORECASE | re.ASCII) for p in parts]
            subjects = (rule.get("examples_positive") or []) + \
                (rule.get("examples_negative") or [])
            for subj in subjects:
                self.assertEqual(bool(full.search(subj)),
                                 any(rx.search(subj) for rx in part_rx),
                                 f"{rule['id']}: {subj!r}")


class PackageTests(unittest.TestCase):
    def test_archive_ships_registry_and_build(self):
        self.assertIn("rules/registry/rules.json", pkg_mod.PACKAGE_FILES)
        self.assertIn("scripts/build.py", pkg_mod.PACKAGE_FILES)

    def test_verify_rejects_symlink_member(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            pkg_mod.build(td)
            archive = td / pkg_mod.archive_name()
            with zipfile.ZipFile(archive) as zf:
                entries = [(i, zf.read(i.filename)) for i in zf.infolist()]
            with zipfile.ZipFile(archive, "w") as zf:
                for info, payload in entries:
                    if info.filename.endswith("README.md"):
                        info.external_attr = 0o120777 << 16
                    zf.writestr(info, payload)
            with self.assertRaises(pkg_mod.PackageError):
                pkg_mod.verify(archive)


class InstallerSafetyTests(unittest.TestCase):
    def test_nginx_allman_brace(self):
        text = "events {}\nhttp\n{\n    server\n    {\n        listen 80;\n    }\n}\n"
        self.assertEqual(len(ng_inst.find_top_level_blocks(text, "http")), 1)
        self.assertEqual(len(ng_inst.find_top_level_blocks(text, "server")), 1)

    def test_nginx_symlinked_destination_refused(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            conf = td / "nginx.conf"
            conf.write_text("events {}\nhttp {\n server { listen 80; }\n}\n",
                            encoding="utf-8")
            idir = td / "naab-gate"
            idir.mkdir()
            try:
                (idir / "naab-gate-maps.conf").symlink_to(td / "outside.conf")
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ng_inst.NginxInstallError):
                ng_inst.install_nginx(conf, install_dir=idir, apply=False)

    def test_nginx_backup_dir_sites_enabled_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            real = td / "vhosts"
            real.mkdir()
            link = td / "sites-enabled"
            try:
                link.symlink_to(real, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            got = ng_inst._backup_dir(link / "example.conf")
            self.assertEqual(got.name, ".naabgate-backups")
            self.assertNotIn("vhosts", str(got))

    def test_nginx_relative_install_dir_space_cwd(self):
        with tempfile.TemporaryDirectory() as td:
            spaced = pathlib.Path(td) / "dir with space"
            spaced.mkdir()
            with mock.patch.object(pathlib.Path, "cwd", return_value=spaced):
                with self.assertRaises(ng_inst.NginxInstallError):
                    ng_inst._validate_install_dir("naab-gate")

    def test_apache_new_file_race_refused(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / ".htaccess"
            orig_read = ap_inst._read

            def racing_read(path):
                result = orig_read(path)
                target.write_text("# created meanwhile\n", encoding="utf-8")
                return result

            with mock.patch.object(ap_inst, "_read", racing_read):
                with self.assertRaises(ap_inst.InstallError):
                    ap_inst.install(target, apply=True)
            self.assertEqual(target.read_text(encoding="utf-8"),
                             "# created meanwhile\n")


class ExclusionsTests(unittest.TestCase):
    def test_caps_and_alias_and_version(self):
        data = {"schema_version": 1, "exclusions": [{
            "rule": "NG-001", "hosts": [f"h{i}.example.com" for i in range(100)],
            "reason": "x"}]}
        errors = ng_excl.validate_exclusions(data, {"NG-001"})
        self.assertTrue(any("too many hosts" in e for e in errors))
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "exclusions.json"
            cfg.write_text(json.dumps({"schema_version": 1, "exclusions": []}),
                           encoding="utf-8")
            rc = ng_excl.main(["--config", str(cfg), "--output", str(cfg)])
            self.assertEqual(rc, 1)
            self.assertIn("exclusions", cfg.read_text(encoding="utf-8"))


class EvaluatorAndSoakTests(unittest.TestCase):
    def test_empty_corpus_fails(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            empty = td / "empty.json"
            empty.write_text(json.dumps(
                {"dataset_version": "1", "cases": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                evaluate_rules.evaluate(mal_path=empty)

    def test_soak_config_validation(self):
        for kwargs in ({"attack_ratio": 0}, {"attack_ratio": 1}):
            with self.assertRaises(ValueError):
                soak_test.run_soak("http://127.0.0.1:9", **kwargs)
        with self.assertRaises(ValueError):
            soak_test.run_soak("ftp://127.0.0.1", attack_ratio=0.1)



class OrgConsistencyTests(unittest.TestCase):
    """2026-12-28 org review: brand header/footer + hygiene encoding."""

    def test_metadata_validation_passes_with_org_consistency(self):
        _version, errors = vm_mod.validate()
        self.assertEqual(errors, [])

    def test_brand_assets_packaged_and_present(self):
        for rel in ("assets/brand/naab-gate-logo-light.svg",
                    "assets/brand/naab-gate-logo-dark.svg"):
            self.assertIn(rel, pkg_mod.PACKAGE_FILES)
            self.assertTrue((ROOT / rel).is_file(), rel)

    def test_gitignore_does_not_ignore_tracked_artifacts(self):
        lines = {ln.strip() for ln in (ROOT / ".gitignore").read_text(
            encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")}
        for banned in ("dist-release/", "eval-reports/", "*.zip", "dist/"):
            self.assertNotIn(banned, lines)
        self.assertIn("*manual-apply*.zip", lines)
        self.assertTrue((ROOT / ".editorconfig").is_file())


if __name__ == "__main__":
    unittest.main()
