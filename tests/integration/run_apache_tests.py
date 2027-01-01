#!/usr/bin/env python3
"""Integration tests: run real requests against real Apache 2.4 + NaaB Gate.

Usage:
  python tests/integration/run_apache_tests.py [--binary PATH_TO_HTTPD_OR_APACHE2]
Without --binary, httpd/apache2 is auto-detected on PATH
(CI installs apache2; locally on Windows pass the Apache Lounge httpd.exe).

Exit code 0 only if every case passes. Variants exercised:
  baseline (no .htaccess), core, core+exclusion env, core+global disable,
  core+bots optional module, core+hardening, core+wordpress profile,
  POST-body limitation probe.
"""
import argparse
import http.client
import json
import pathlib
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from apache_harness import ApacheInstance, find_binary  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "requests.json"
DIST = ROOT / "dist" / "apache"


def expand(path):
    return (path.replace("{{LONG_QS_8200}}", "A" * 8200)
                .replace("{{LONG_URI_8200}}", "A" * 8200)
                .replace("{{LONG_QS_2000}}", "A" * 2000))


class Results:
    def __init__(self):
        self.passed = 0
        self.failed = []

    def check(self, name, ok, detail=""):
        if ok:
            self.passed += 1
            print(f"  PASS {name}")
        else:
            self.failed.append((name, detail))
            print(f"  FAIL {name} :: {detail}")


def request(port, case):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    body = case.get("body")
    headers = dict(case.get("headers", {}))
    if body is not None:
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    try:
        conn.request(case["method"], expand(case["path"]), body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    finally:
        conn.close()


def run_cases(inst, cases, expect_block, results, label):
    print(f"[{label}] {len(cases)} cases")
    for case in cases:
        try:
            status, _h, _b = request(inst.port, case)
        except Exception as exc:  # one bad case fails, not the whole suite
            results.check(f"{label}: {case['name']}", False, f"request error: {exc}")
            continue
        want_block = case.get("expect_block", expect_block)
        if "expect_status" in case:
            expected = case["expect_status"]
            expected_list = expected if isinstance(expected, list) else [expected]
            ok = status in expected_list
            detail = f"expected status in {expected_list}, got {status}"
        elif want_block:
            ok = status == 403
            detail = f"expected 403, got {status}"
        else:
            # Allowed means: not blocked by the firewall AND not a server
            # failure. A 500/503 is never a successful "allowed" outcome
            # (audit P2: non-403 alone misclassifies server errors).
            ok = status != 403 and status < 500
            detail = f"expected allowed (non-403, non-5xx), got {status}"
        results.check(f"{label}: {case['name']}", ok, detail)


def registry_target_case(rule, example):
    """Map one registry example string to an HTTP request by rule target."""
    target = rule["target"]
    # Registry examples are pattern-target strings and may contain literal
    # spaces (e.g. `<script src=x>`); a request line cannot. Encode spaces
    # as %20 — patterns include %20 alternatives wherever a separator matters.
    if target in ("QUERY_STRING", "REQUEST_URI", "THE_REQUEST"):
        example = example.replace(" ", "%20")
    if target == "QUERY_STRING":
        return {"method": "GET", "path": "/?" + example}
    if target in ("REQUEST_URI", "THE_REQUEST"):
        return {"method": "GET", "path": example}
    if target == "REQUEST_METHOD":
        return {"method": example, "path": "/"}
    if target == "HTTP_COOKIE":
        return {"method": "GET", "path": "/", "headers": {"Cookie": example}}
    if target == "HTTP_USER_AGENT":
        return {"method": "GET", "path": "/", "headers": {"User-Agent": example}}
    if target == "HTTP_REFERER":
        return {"method": "GET", "path": "/", "headers": {"Referer": example}}
    raise ValueError(f"unhandled target {target}")


def registry_cases(rules, positives=True, negatives=True):
    """Per-rule positive/negative examples, as Apache-level cases.

    This closes the gap where registry negatives were only checked with
    Python's `re` (audit P2): every example now runs against real Apache/PCRE.
    Positives are additionally run with only their own rule enabled
    (audit TQ-01) so the block is attributable to that rule, while negatives
    run against the full ruleset to catch cross-rule false positives.
    """
    cases = []
    for rule in rules:
        if positives:
            for i, ex in enumerate(rule["positive_examples"]):
                case = registry_target_case(rule, ex)
                case["name"] = f"{rule['id']} registry-positive-{i}"
                case["expect_block"] = True
                cases.append(case)
        if negatives:
            for i, ex in enumerate(rule["negative_examples"]):
                case = registry_target_case(rule, ex)
                case["name"] = f"{rule['id']} registry-negative-{i}"
                case["expect_block"] = False
                cases.append(case)
    return cases


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--binary", default=None, help="path to httpd/apache2 binary")
    parser.add_argument("--keep-workdir", default=None, help="directory to keep test files in (debugging)")
    args = parser.parse_args()

    binary = find_binary(args.binary)
    if not binary or not pathlib.Path(binary).exists():
        print("No Apache binary found. Install apache2/httpd or pass --binary. "
              "On Windows, point at the Apache Lounge httpd.exe.", file=sys.stderr)
        return 2

    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    core = (DIST / ".htaccess").read_text(encoding="utf-8")
    bots = (DIST / "bots.htaccess.optional").read_text(encoding="utf-8")
    cookie = (DIST / "cookie.htaccess.optional").read_text(encoding="utf-8")
    hardening = (DIST / "hardening.htaccess.optional").read_text(encoding="utf-8")
    wp_profile = (DIST / "wordpress.htaccess.optional").read_text(encoding="utf-8")

    workdir = pathlib.Path(args.keep_workdir) if args.keep_workdir else pathlib.Path(tempfile.mkdtemp(prefix="naabgate-test-"))
    workdir.mkdir(parents=True, exist_ok=True)
    inst = ApacheInstance(binary, workdir).prepare()
    results = Results()
    print(f"Apache binary: {binary}")
    print(f"Workdir: {workdir}  port: {inst.port}")
    try:
        inst.start()
        print(f"Server ready: {inst.base_url}")

        # 1. Baseline: no firewall. Attack-shaped URL must pass (proves the
        #    403s below come from NaaB Gate, not from Apache defaults),
        #    except .htaccess itself which Apache denies by default.
        print("[baseline] no .htaccess")
        inst.set_htaccess("")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
        results.check("baseline: UNION SELECT passes without firewall", status != 403, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/.htaccess"})
        print(f"  INFO baseline: /.htaccess without NaaB Gate -> {status} (Apache default FilesMatch may deny it)")

        # 2. Core firewall.
        inst.set_htaccess(core)
        run_cases(inst, fixtures["core_block"], True, results, "core/block")
        run_cases(inst, fixtures["core_allow"], False, results, "core/allow")

        # 3. Per-rule exclusion via E-flag capture (SetEnv does NOT work:
        #    mod_env applies at fixup, after per-dir rewrite — verified).
        print("[exclusion] E-flag NAAB_GATE_EXCLUDE_NG003=1 + core")
        excl = ("<IfModule mod_rewrite.c>\nRewriteEngine On\n"
                "RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]\n</IfModule>\n")
        inst.set_htaccess(excl + core)
        status, _, _ = request(inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
        results.check("exclusion: NG-003 excluded request passes", status != 403, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/?q=%3Cscript%3Ealert(1)"})
        results.check("exclusion: other rules still block (NG-007)", status == 403, f"got {status}")

        # 3b. Scoped exclusion: NG-003 off only under /search/.
        print("[exclusion-scoped] NG-003 excluded only under ^/search/")
        scoped = ("<IfModule mod_rewrite.c>\nRewriteEngine On\n"
                  "RewriteCond %{REQUEST_URI} ^/search/ [NC]\n"
                  "RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]\n</IfModule>\n")
        inst.set_htaccess(scoped + core)
        status, _, _ = request(inst.port, {"method": "GET", "path": "/search/?id=1%20UNION%20SELECT%201"})
        results.check("scoped exclusion: passes under /search/", status != 403, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/other/?id=1%20UNION%20SELECT%201"})
        results.check("scoped exclusion: still blocks outside /search/", status == 403, f"got {status}")

        # 4. Global emergency disable (E-flag capture) + execution modes (blocking/monitor/disabled/invalid).
        print("[disable] E-flag NAAB_GATE_DISABLE=1 + core")
        disable = ("<IfModule mod_rewrite.c>\nRewriteEngine On\n"
                   "RewriteRule .* - [E=NAAB_GATE_DISABLE:1]\n</IfModule>\n")
        inst.set_htaccess(disable + core)
        status, _, _ = request(inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
        results.check("disable: attack passes with global off-switch", status != 403, f"got {status}")

        print("[modes] blocking (default), monitor (core+bots), disabled, invalid typo fail-safe")
        log_conf = (DIST / "naab-gate-logging.conf").read_text(encoding="utf-8")
        sec_log = workdir / "naabgate-security.jsonl"
        orig_conf = inst.conf.read_text(encoding="utf-8")
        # Separate Apache instance with server-level JSON logging for accurate log assertions.
        log_wd = workdir / "log-test"
        log_inst = ApacheInstance(binary, log_wd).prepare()
        log_snippet = log_conf.replace("logs/naabgate-security.jsonl", str(sec_log).replace("\\", "/"))
        log_inst.conf.write_text(log_inst.conf.read_text(encoding="utf-8") + "\n" + log_snippet + "\n", encoding="utf-8")
        try:
            log_inst.set_htaccess(core)
            log_inst.start()
            s_blk, _, _ = request(log_inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201&pwd=TOPSECRET"})
            results.check("modes: default blocking returns 403", s_blk == 403, f"got {s_blk}")

            mon_hdr = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n</IfModule>\n"
            log_inst.set_htaccess(mon_hdr + core + "\n" + bots)
            s_mon, _, _ = request(log_inst.port, {
                "method": "GET",
                "path": "/?id=1%20UNION%20SELECT%201&token=SECRETTOK",
                "headers": {
                    "Cookie": "session=SECRETCOOKIE",
                    "Authorization": "Bearer SECRETAUTH",
                    "User-Agent": 'sqlmap/1.8"\\inj',
                },
            })
            results.check("modes: monitor allows suspicious request (core+bots, no 403)",
                          s_mon == 200, f"got {s_mon}")

            dis_hdr = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=NAAB_GATE_MODE:disabled]\n</IfModule>\n"
            wp_tail = "\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^wp-virtual-page$ index.html [L]\n</IfModule>\n"
            log_inst.set_htaccess(dis_hdr + core + wp_tail)
            s_dis, _, _ = request(log_inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
            results.check("modes: disabled mode skips inspection", s_dis == 200, f"got {s_dis}")
            s_dis_wp, _, _ = request(log_inst.port, {"method": "GET", "path": "/wp-virtual-page"})
            results.check("modes: disabled [S=N] preserves downstream rewrite rule", s_dis_wp == 200, f"got {s_dis_wp}")

            log_inst.set_htaccess(core + wp_tail)
            s_blk_wp, _, _ = request(log_inst.port, {"method": "GET", "path": "/wp-virtual-page"})
            results.check("modes: blocking preserves downstream rewrite rule on benign path", s_blk_wp == 200, f"got {s_blk_wp}")

            # Verify REDIRECT_NAAB_GATE_* preservation across internal redirects (WordPress/Laravel front-controller).
            redir_tail = "\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . index.html [L]\n</IfModule>\n"
            s_excl = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteCond %{REQUEST_URI} ^/search/ [NC]\nRewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]\n</IfModule>\n"
            log_inst.set_htaccess(s_excl + core + redir_tail)
            s_re_ok, _, _ = request(log_inst.port, {"method": "GET", "path": "/search/?q=1%20UNION%20SELECT%201"})
            s_re_no, _, _ = request(log_inst.port, {"method": "GET", "path": "/other/?q=1%20UNION%20SELECT%201"})
            results.check("modes: scoped exclusion survives internal redirect (/search/ 200, /other/ 403)",
                          s_re_ok == 200 and s_re_no == 403, f"ok={s_re_ok} no={s_re_no}")

            s_mon = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteCond %{REQUEST_URI} ^/mon/ [NC]\nRewriteRule .* - [E=NAAB_GATE_MODE:monitor]\n</IfModule>\n"
            log_inst.set_htaccess(s_mon + core + redir_tail)
            s_rm_ok, _, _ = request(log_inst.port, {"method": "GET", "path": "/mon/?q=1%20UNION%20SELECT%201"})
            s_rm_no, _, _ = request(log_inst.port, {"method": "GET", "path": "/other-mon/?q=1%20UNION%20SELECT%201"})
            results.check("modes: scoped monitor survives internal redirect (/mon/ 200, /other-mon/ 403)",
                          s_rm_ok == 200 and s_rm_no == 403, f"ok={s_rm_ok} no={s_rm_no}")

            s_dis = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteCond %{REQUEST_URI} ^/dis/ [NC]\nRewriteRule .* - [E=NAAB_GATE_MODE:disabled]\n</IfModule>\n"
            log_inst.set_htaccess(s_dis + core + redir_tail)
            s_rd_ok, _, _ = request(log_inst.port, {"method": "GET", "path": "/dis/?q=1%20UNION%20SELECT%201"})
            s_rd_no, _, _ = request(log_inst.port, {"method": "GET", "path": "/other-dis/?q=1%20UNION%20SELECT%201"})
            results.check("modes: scoped disabled survives internal redirect (/dis/ 200, /other-dis/ 403)",
                          s_rd_ok == 200 and s_rd_no == 403, f"ok={s_rd_ok} no={s_rd_no}")

            typo_hdr = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=NAAB_GATE_MODE:bogus]\n</IfModule>\n"
            log_inst.set_htaccess(typo_hdr + core)
            s_typo, _, _ = request(log_inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
            results.check("modes: invalid mode fails safe to blocking (403)", s_typo == 403, f"got {s_typo}")
        finally:
            log_inst.stop()
        events = []
        if sec_log.exists():
            raw_log = sec_log.read_text(encoding="utf-8")
            results.check("logging: no query-string secrets/cookies/auth leaked",
                          all(s not in raw_log for s in ("TOPSECRET", "SECRETTOK", "SECRETCOOKIE", "SECRETAUTH")),
                          "secret substring found in security log")
            for ln in raw_log.splitlines():
                if ln.strip():
                    events.append(json.loads(ln))
        results.check("logging: 7 JSON events emitted (blocking, monitor, redir-other, redir-mon, redir-mon-other, redir-dis-other, typo->blocking)",
                      len(events) == 7, f"got {len(events)} events: {events}")
        if len(events) == 7:
            results.check("logging: blocking event decision=blocked rule=NG-003",
                          events[0]["rule_id"] == "NG-003" and events[0]["decision"] == "blocked"
                          and events[0]["mode"] == "blocking" and events[0]["severity"] == "high",
                          str(events[0]))
            results.check("logging: monitor event decision=would_block first-match-wins NG-003",
                          events[1]["rule_id"] == "NG-003" and events[1]["decision"] == "would_block"
                          and events[1]["mode"] == "monitor" and events[1]["status"] == 200,
                          str(events[1]))
            results.check("logging: scoped monitor internal-redirect event logged as would_block NG-003",
                          events[3]["path"] == "/mon/" and events[3]["rule_id"] == "NG-003"
                          and events[3]["decision"] == "would_block" and events[3]["mode"] == "monitor",
                          str(events[3]))
            results.check("logging: invalid mode logged as blocking/blocked",
                          events[-1]["mode"] == "blocking" and events[-1]["decision"] == "blocked",
                          str(events[-1]))
        _ = orig_conf

        # 5. Optional bots module (must NOT be in core by itself).
        print("[bots] core alone must allow sqlmap UA; core+bots must block it")
        inst.set_htaccess(core)
        status, _, _ = request(inst.port, fixtures["bots_block"][0])
        results.check("bots: sqlmap UA allowed by core alone", status != 403, f"got {status}")
        inst.set_htaccess(core + "\n" + bots)
        run_cases(inst, fixtures["bots_block"], True, results, "bots/block")
        run_cases(inst, fixtures["bots_allow"], False, results, "bots/allow")

        print("[cookie] core alone must allow cookie payload; core+cookie must block it")
        inst.set_htaccess(core)
        status, _, _ = request(inst.port, fixtures["cookie_block"][0])
        results.check("cookie: script cookie allowed by core alone", status != 403, f"got {status}")
        inst.set_htaccess(core + "\n" + cookie)
        run_cases(inst, fixtures["cookie_block"], True, results, "cookie/block")
        run_cases(inst, fixtures["cookie_allow"], False, results, "cookie/allow")

        # 6. Hardening module.
        print("[hardening] core + hardening")
        inst.set_htaccess(core + "\n" + hardening)
        run_cases(inst, fixtures["hardening_block"], True, results, "hardening/block")
        status, headers, _ = request(inst.port, {"method": "GET", "path": "/"})
        header_map = {k.lower(): v for k, v in headers}
        results.check("hardening: X-Content-Type-Options header set",
                      header_map.get("x-content-type-options") == "nosniff",
                      f"headers={header_map.get('x-content-type-options')!r}")
        results.check("hardening: X-Frame-Options header set",
                      header_map.get("x-frame-options") == "SAMEORIGIN",
                      f"headers={header_map.get('x-frame-options')!r}")
        results.check("hardening: Referrer-Policy header set",
                      header_map.get("referrer-policy") == "strict-origin-when-cross-origin",
                      f"headers={header_map.get('referrer-policy')!r}")
        results.check("hardening: X-Permitted-Cross-Domain-Policies header set",
                      header_map.get("x-permitted-cross-domain-policies") == "none",
                      f"headers={header_map.get('x-permitted-cross-domain-policies')!r}")
        results.check("hardening: X-XSS-Protection header set",
                      header_map.get("x-xss-protection") == "0",
                      f"headers={header_map.get('x-xss-protection')!r}")
        hsts = header_map.get("strict-transport-security", "")
        # Over this plain-HTTP harness the HTTPS expr gate means HSTS is
        # correctly absent; the host-only default is asserted on the shipped
        # file content in the unit tests. Live, it must never carry
        # includeSubDomains by default.
        results.check("hardening: HSTS never emits includeSubDomains by default",
                      "includesubdomains" not in hsts.lower(),
                      f"headers={hsts!r}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/.env.example"})
        results.check("hardening: .env.example stays public", status != 403, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/.env.example.secret"})
        results.check("hardening: .env.example.secret denied", status == 403, f"got {status}")

        # 7. WordPress profile.
        print("[wordpress] core + wordpress profile")
        inst.set_htaccess(core + "\n" + wp_profile)
        run_cases(inst, fixtures["wordpress_block"], True, results, "wordpress/block")
        run_cases(inst, fixtures["wordpress_allow"], False, results, "wordpress/allow")

        # 7b. Registry corpus against real Apache/PCRE (audit P2 + TQ-01):
        # every per-rule positive/negative example, target-aware, not just
        # Python re. Negatives run against the full ruleset (cross-rule FP
        # detection); positives run with ONLY their own rule rendered
        # (build.render_block for a single rule) so a 403 is attributable
        # to that rule rather than an overlapping one.
        print("[registry] per-rule positive/negative examples vs real Apache")
        sys.path.insert(0, str(ROOT / "scripts"))
        import build as build_mod  # noqa: E402
        registry = json.loads((ROOT / "rules" / "registry" / "rules.json").read_text(encoding="utf-8"))
        registry_version = registry["registry_version"]
        core_rules = [r for r in registry["rules"] if r["module"] == "core" and r["default_enabled"]]
        bots_rules = [r for r in registry["rules"] if r["module"] == "bots"]
        cookie_rules = [r for r in registry["rules"] if r["module"] == "cookie"]
        inst.set_htaccess(core)
        run_cases(inst, registry_cases(core_rules, positives=False), False, results, "registry/core-negatives")
        for rule in core_rules:
            inst.set_htaccess(build_mod.render_block([rule], registry_version, optional=False))
            iso_cases = registry_cases([rule], negatives=False)
            if sys.platform == "win32" and rule["target"] == "THE_REQUEST":
                # On Windows Apache with default AllowEncodedSlashes Off, backslash
                # is a path separator: raw '\' in URI path is rejected by core with
                # 400 (AH10244) and '%5c' returns 404 before .htaccess runs (verified
                # 403 with AllowEncodedSlashes NoDecode). Linux stays strict 403.
                for c in iso_cases:
                    path_only = c["path"].split("?", 1)[0]
                    if "\\" in path_only:
                        c["expect_status"] = [400, 403]
                    elif "%5c" in path_only.lower():
                        c["expect_status"] = [403, 404]
            run_cases(inst, iso_cases, True, results,
                      f"registry/core-isolated:{rule['id']}")
        inst.set_htaccess(core + "\n" + bots)
        run_cases(inst, registry_cases(bots_rules, positives=False), False, results, "registry/bots-negatives")
        for rule in bots_rules:
            inst.set_htaccess(build_mod.render_block([rule], registry_version, optional=True))
            run_cases(inst, registry_cases([rule], negatives=False), True, results,
                      f"registry/bots-isolated:{rule['id']}")
        inst.set_htaccess(core + "\n" + cookie)
        run_cases(inst, registry_cases(cookie_rules, positives=False), False, results, "registry/cookie-negatives")
        for rule in cookie_rules:
            inst.set_htaccess(build_mod.render_block([rule], registry_version, optional=True))
            run_cases(inst, registry_cases([rule], negatives=False), True, results,
                      f"registry/cookie-isolated:{rule['id']}")

        # 7c. BOM regression (rc1 P1 + rc2 P1): Apache itself 500s on a
        # BOM-prefixed .htaccess (verified: baseline also 500), so the
        # installer must fail closed — refuse, change nothing, create no
        # backup. After the admin strips the BOM (the documented remedy),
        # installation must succeed and requests must behave normally.
        print("[bom] installer refuses BOM file fail-closed; stripped file installs")
        sys.path.insert(0, str(ROOT / "scripts"))
        import install as install_mod  # noqa: E402
        bom_target = inst.docroot / ".htaccess"
        bom_bytes = b"\xef\xbb\xbf# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n"
        bom_target.write_bytes(bom_bytes)
        refused = False
        try:
            install_mod.install(bom_target, apply=True)
        except install_mod.InstallError:
            refused = True
        results.check("bom: install refused on BOM file", refused, "no InstallError raised")
        results.check("bom: BOM file byte-identical after refusal",
                      bom_target.read_bytes() == bom_bytes, "file was modified")
        backups = list(inst.docroot.glob(".htaccess.naabgate-backup-*"))
        results.check("bom: no backup created on refusal", backups == [], f"backups={backups}")
        # Admin follows the refusal message: strip BOM, re-run installer.
        bom_target.write_bytes(bom_bytes[len(b"\xef\xbb\xbf"):])
        install_mod.install(bom_target, apply=True)
        status, _, _ = request(inst.port, {"method": "GET", "path": "/"})
        results.check("bom: legitimate request returns exactly 200 after BOM strip + install",
                      status == 200, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
        results.check("bom: attack blocked after BOM strip + install", status == 403, f"got {status}")

        # 8. Subdirectory install: core block must also work from a subdir .htaccess.
        print("[subdir] core block copied into subdirectory")
        subdir = inst.docroot / "app"
        subdir.mkdir(exist_ok=True)
        (subdir / "index.html").write_text("subdir\n", encoding="utf-8")
        (subdir / ".htaccess").write_text(core, encoding="utf-8")
        inst.set_htaccess("")  # remove root block; subdir block alone must protect
        status, _, _ = request(inst.port, {"method": "GET", "path": "/app/?id=1%20UNION%20SELECT%201"})
        results.check("subdir: block works from subdirectory .htaccess", status == 403, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/app/"})
        results.check("subdir: legitimate subdir request passes", status != 403, f"got {status}")
    finally:
        inst.stop()
        if not args.keep_workdir:
            shutil.rmtree(workdir, ignore_errors=True)

    print()
    print(f"RESULT: {results.passed} passed, {len(results.failed)} failed")
    if results.failed:
        print("FAILURES:")
        for name, detail in results.failed:
            print(f" - {name} :: {detail}")
        print("--- Apache error log (tail) ---")
        print(inst.error_log_tail(60))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
