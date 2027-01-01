#!/usr/bin/env python3
"""Integration tests: real Nginx + generated NaaB Gate maps/server includes.

Usage:
  python tests/integration/run_nginx_tests.py [--binary PATH_TO_NGINX]
Without --binary, nginx is auto-detected on PATH.

Phases swap the included maps/server/mode/exclusions files and reload nginx
(graceful), mirroring Apache coverage and testing Nginx-specific capabilities:
  baseline, core fixtures, registry negatives (full ruleset), registry positives
  isolated per-rule, execution modes (blocking/monitor/disabled/invalid),
  structured JSON logging & redaction, user-managed exclusions, bots module,
  hardening snippet, and automated scripts/install_nginx.py round-trip.
"""
import argparse
import http.client
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent / "scripts"))
from run_apache_tests import expand, registry_cases  # noqa: E402
import build as build_mod  # noqa: E402
import install_nginx as install_nginx_mod  # noqa: E402
import nginx_exclusions  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "requests.json"
DIST_NGINX = ROOT / "dist" / "nginx"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


class NginxInstance:
    def __init__(self, binary, workdir):
        self.binary = pathlib.Path(binary)
        self.workdir = pathlib.Path(workdir)
        self.prefix = self.workdir / "prefix"
        self.docroot = self.workdir / "docroot"
        self.port = free_port()
        self.conf = self.workdir / "nginx-test.conf"
        self.mode_file = self.workdir / "current-mode.conf"
        self.maps_file = self.workdir / "current-maps.conf"
        self.excl_file = self.workdir / "current-exclusions.conf"
        self.server_file = self.workdir / "current-server.conf"
        self.security_log = self.workdir / "security.jsonl"
        self.error_log = self.workdir / "error.log"
        self.proc = None

    def prepare(self):
        self.docroot.mkdir(parents=True, exist_ok=True)
        (self.docroot / "index.html").write_text("<html>naab-gate-nginx-test</html>\n", encoding="utf-8")
        self.prefix.mkdir(parents=True, exist_ok=True)
        (self.prefix / "logs").mkdir(parents=True, exist_ok=True)
        for d in ("client_body_temp", "proxy_temp", "fastcgi_temp", "scgi_temp", "uwsgi_temp"):
            (self.prefix / "temp" / d).mkdir(parents=True, exist_ok=True)
        # When run as root, nginx workers drop to www-data/nobody and cannot
        # traverse mkdtemp's 0700 workdir (readiness then never succeeds).
        # Make the tree traversable/readable; temp dirs need worker write.
        for d in (self.workdir, self.docroot, self.prefix, self.prefix / "logs",
                  self.prefix / "temp"):
            d.chmod(0o755)
        for d in ("client_body_temp", "proxy_temp", "fastcgi_temp", "scgi_temp", "uwsgi_temp"):
            (self.prefix / "temp" / d).chmod(0o777)
        (self.docroot / "index.html").chmod(0o644)
        mime_candidates = [
            self.binary.resolve().parent.parent / "conf" / "mime.types",
            pathlib.Path("/etc/nginx/mime.types"),
        ]
        mime_line = ""
        for cand in mime_candidates:
            if cand.exists():
                mime_line = f'include "{cand}";'
                break
        logging_conf = (DIST_NGINX / "naab-gate-logging.conf").read_text(encoding="utf-8")
        conf = f"""
pid "{self.prefix.as_posix()}/nginx.pid";
error_log "{self.error_log.as_posix()}" warn;
daemon off;
worker_processes 1;
events {{ worker_connections 64; }}
http {{
    {mime_line}
    client_header_buffer_size 32k;
    large_client_header_buffers 4 32k;
    {logging_conf}
    access_log "{self.workdir.as_posix()}/access.log";
    include "{self.mode_file.as_posix()}";
    include "{self.maps_file.as_posix()}";
    include "{self.excl_file.as_posix()}";
    server {{
        listen 127.0.0.1:{self.port};
        server_name excluded.example;
        root "{self.docroot.as_posix()}";
        index index.html;
        access_log "{self.security_log.as_posix()}" naabgate_json if=$naab_log;
        include "{self.server_file.as_posix()}";
        location / {{ try_files $uri $uri/ =404; }}
    }}
    # Second vhost so host-scoped exclusions/modes (keyed on the
    # config-controlled $server_name) can be tested honestly: the Host
    # header selects the vhost, it cannot spoof the mode/exclusion key.
    server {{
        listen 127.0.0.1:{self.port};
        server_name other.example;
        root "{self.docroot.as_posix()}";
        index index.html;
        access_log "{self.security_log.as_posix()}" naabgate_json if=$naab_log;
        include "{self.server_file.as_posix()}";
        location / {{ try_files $uri $uri/ =404; }}
    }}
}}
"""
        self.conf.write_text(conf, encoding="utf-8")
        self.mode_file.write_text((DIST_NGINX / "naab-gate-mode.conf").read_text(encoding="utf-8"), encoding="utf-8")
        self.maps_file.write_text("# empty (baseline)\n", encoding="utf-8")
        self.excl_file.write_text("# empty (baseline)\n", encoding="utf-8")
        self.server_file.write_text('set $naab_rule "";\nset $naab_severity "";\nset $naab_confidence "";\nset $naab_category "";\nset $naab_effective_mode "";\nset $naab_decision "";\nset $naab_log "";\n', encoding="utf-8")
        return self

    def set_includes(self, maps_text, server_text, mode_text=None, excl_text=None):
        def _atomic(path, text):
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(path)
        _atomic(self.maps_file, maps_text)
        _atomic(self.server_file, server_text)
        if mode_text is not None:
            _atomic(self.mode_file, mode_text)
        if excl_text is not None:
            _atomic(self.excl_file, excl_text)

    def _signal(self, sig, check=False):
        proc = subprocess.run([str(self.binary), "-s", sig, "-c", str(self.conf), "-p", str(self.prefix)],
                              capture_output=True, text=True, timeout=30)
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"nginx -s {sig} failed rc={proc.returncode}: {proc.stderr or proc.stdout}\n{self.error_tail()}")
        return proc

    def _worker_pids(self):
        # POSIX only (Linux CI / local root runs); empty set elsewhere,
        # where reload() falls back to the readiness poll alone.
        pids = set()
        if self.proc is None:
            return pids
        proc_dir = pathlib.Path("/proc")
        if not proc_dir.is_dir():
            return pids
        for entry in proc_dir.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
                ppid = int(stat.rsplit(")", 1)[1].split()[1])
            except Exception:
                continue
            if ppid == self.proc.pid:
                pids.add(int(entry.name))
        return pids

    def reload(self):
        # Validate BEFORE signaling: `nginx -s reload` returns 0 when the
        # signal is delivered even if the new config is invalid (master
        # keeps old workers), which would silently test the previous
        # config and false-pass the artifact under test.
        proc = subprocess.run(
            [str(self.binary), "-t", "-c", str(self.conf), "-p", str(self.prefix)],
            capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(
                f"nginx -t failed before reload: {proc.stderr or proc.stdout}\n{self.error_tail()}")
        old_workers = self._worker_pids()
        self._signal("reload", check=True)
        # Wait until the pre-reload workers have exited: they keep serving
        # the OLD config during graceful shutdown, and a bare GET / 200
        # readiness poll cannot tell old from new (both return 200), which
        # made whole phases silently test the previous config.
        deadline = time.time() + 15
        while old_workers and time.time() < deadline:
            if not (old_workers & self._worker_pids()):
                break
            time.sleep(0.1)
        # Poll for readiness instead of a fixed sleep.
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                conn.request("GET", "/")
                resp = conn.getresponse(); body = resp.read(); conn.close()
                if resp.status == 200 and b"naab-gate-nginx-test" in body:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"nginx did not become ready after reload\n{self.error_tail()}")

    def start(self):
        self._stdout_file = open(self.workdir / "nginx-stdout.log", "wb")
        # closed in stop(); initialized here so stop() is safe pre-start
        self.proc = subprocess.Popen(
            [str(self.binary), "-c", str(self.conf), "-p", str(self.prefix)],
            stdout=self._stdout_file, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"nginx exited early rc={self.proc.returncode}\n{self.error_tail()}")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                conn.request("GET", "/")
                resp = conn.getresponse(); body = resp.read(); conn.close()
                if resp.status == 200 and b"naab-gate-nginx-test" in body:
                    return self
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError(f"nginx did not become ready\n{self.error_tail()}")

    def stop(self):
        try:
            self._signal("quit")
            time.sleep(0.5)
        except Exception:
            pass
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate(); self.proc.wait(timeout=10)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        stdout_file = getattr(self, "_stdout_file", None)
        if stdout_file is not None:
            try:
                stdout_file.close()
            except Exception:
                pass
            self._stdout_file = None

    def error_tail(self, n=30):
        if self.error_log.exists():
            return "\n".join(self.error_log.read_text(encoding="utf-8", errors="replace").splitlines()[-n:])
        return ""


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
        except Exception as exc:
            results.check(f"{label}: {case['name']}", False, f"request error: {exc}")
            continue
        want_block = case.get("expect_block", expect_block)
        if "expect_status" in case:
            exp = case["expect_status"]
            exp_list = exp if isinstance(exp, list) else [exp]
            ok = status in exp_list
            detail = f"expected status in {exp_list}, got {status}"
        elif want_block:
            ok = status == 403
            detail = f"expected 403, got {status}"
        else:
            ok = status != 403 and status < 500
            detail = f"expected allowed (non-403, non-5xx), got {status}"
        results.check(f"{label}: {case['name']}", ok, detail)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--binary", default=None)
    parser.add_argument("--keep-workdir", default=None)
    args = parser.parse_args()

    binary = args.binary or shutil.which("nginx")
    if not binary or not pathlib.Path(binary).exists():
        print("No nginx binary found; pass --binary or install nginx.", file=sys.stderr)
        return 2

    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    registry = json.loads((ROOT / "rules" / "registry" / "rules.json").read_text(encoding="utf-8"))
    version = registry["registry_version"]
    all_rules = registry["rules"]
    core_rules = [r for r in all_rules if r["module"] == "core" and r["default_enabled"]]
    bots_rules = [r for r in all_rules if r["module"] == "bots"]
    cookie_rules = [r for r in all_rules if r["module"] == "cookie"]
    mode_default = (DIST_NGINX / "naab-gate-mode.conf").read_text(encoding="utf-8")
    core_maps = (DIST_NGINX / "naab-gate-maps.conf").read_text(encoding="utf-8")
    empty_excl = (DIST_NGINX / "naab-gate-exclusions-maps.conf").read_text(encoding="utf-8")
    core_server = (DIST_NGINX / "naab-gate-server.conf").read_text(encoding="utf-8")
    bots_maps = (DIST_NGINX / "naab-gate-bots-maps.conf").read_text(encoding="utf-8")
    bots_server = (DIST_NGINX / "naab-gate-bots-server.conf").read_text(encoding="utf-8")
    cookie_maps = (DIST_NGINX / "naab-gate-cookie-maps.conf").read_text(encoding="utf-8")
    cookie_server = (DIST_NGINX / "naab-gate-cookie-server.conf").read_text(encoding="utf-8")
    hardening_conf = (DIST_NGINX / "naab-gate-hardening.conf").read_text(encoding="utf-8")

    workdir = pathlib.Path(args.keep_workdir) if args.keep_workdir else pathlib.Path(tempfile.mkdtemp(prefix="naab-nginx-"))
    workdir.mkdir(parents=True, exist_ok=True)
    inst = NginxInstance(binary, workdir).prepare()
    results = Results()
    print(f"nginx binary: {binary}\nworkdir: {workdir} port: {inst.port}")
    try:
        inst.start()
        print(f"server ready: http://127.0.0.1:{inst.port}")

        print("[baseline] no includes")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
        results.check("baseline: UNION SELECT passes without firewall", status != 403, f"got {status}")

        print("[core] dist maps+exclusions+server includes")
        inst.set_includes(core_maps, core_server, mode_default, empty_excl); inst.reload()
        run_cases(inst, fixtures["core_block"], True, results, "core/block")
        core_allow = [dict(c) for c in fixtures["core_allow"]]
        for c in core_allow:
            if c["method"] == "CONNECT":
                c["expect_status"] = [400, 405]
        run_cases(inst, core_allow, False, results, "core/allow")

        print("[modes] monitor (core+bots), disabled, invalid mode fail-safe + JSON logging")
        inst.security_log.write_text("", encoding="utf-8")
        inst.set_includes(core_maps + "\n" + bots_maps, core_server + "\n" + bots_server,
                          'map $server_name $naab_mode { default "monitor"; }\n', empty_excl)
        inst.reload()
        s_mon, _, _ = request(inst.port, {
            "method": "GET",
            "path": "/index.html?id=1%20UNION%20SELECT%201&pwd=TOPSECRET",
            "headers": {
                "Cookie": "sid=SECRETCOOKIE",
                "Authorization": "Bearer SECRETAUTH",
                "User-Agent": 'sqlmap/1.8"\\inj',
            },
        })
        results.check("modes: monitor allows suspicious request (core+bots, no 403)",
                      s_mon == 200, f"got {s_mon}")
        time.sleep(0.3)
        raw_log = inst.security_log.read_text(encoding="utf-8") if inst.security_log.exists() else ""
        results.check("logging: no secrets/cookies/auth leaked in Nginx JSON log",
                      all(s not in raw_log for s in ("TOPSECRET", "SECRETCOOKIE", "SECRETAUTH")),
                      "secret leaked")
        mon_events = [json.loads(ln) for ln in raw_log.splitlines() if ln.strip()]
        results.check("logging: monitor JSON event emitted with decision=would_block and NG-003",
                      len(mon_events) == 1
                      and mon_events[0]["rule_id"] == "NG-003"
                      and mon_events[0]["decision"] == "would_block"
                      and mon_events[0]["mode"] == "monitor"
                      and mon_events[0]["status"] == 200,
                      f"events={mon_events}")

        inst.set_includes(core_maps, core_server,
                          'map $server_name $naab_mode { default "disabled"; }\n', empty_excl)
        inst.reload()
        s_dis, _, _ = request(inst.port, {"method": "GET", "path": "/index.html?id=1%20UNION%20SELECT%201"})
        results.check("modes: disabled skips inspection", s_dis == 200, f"got {s_dis}")

        inst.set_includes(core_maps, core_server,
                          'map $server_name $naab_mode { default "bogus"; }\n', empty_excl)
        inst.reload()
        s_typo, _, _ = request(inst.port, {"method": "GET", "path": "/?id=1%20UNION%20SELECT%201"})
        results.check("modes: invalid mode fails safe to blocking (403)", s_typo == 403, f"got {s_typo}")

        print("[exclusions] scoped NG-003 exclusion on /search GET (incl. subpath, not /search-admin)")
        custom_excl = nginx_exclusions.render_exclusions_maps(
            all_rules,
            {"schema_version": 1, "exclusions": [
                {"rule": "NG-003", "path_prefix": "/search", "methods": ["GET"], "reason": "test scoped exclusion"},
                {"rule": "NG-007", "hosts": ["excluded.example"], "path_prefix": "/docs/", "reason": "test multi host exclusion"},
            ]},
            version,
        )
        inst.set_includes(core_maps, core_server, mode_default, custom_excl); inst.reload()
        s_ex_bare, _, _ = request(inst.port, {"method": "GET", "path": "/search?id=1%20UNION%20SELECT%201"})
        results.check("exclusions: NG-003 allowed on GET /search", s_ex_bare != 403 and s_ex_bare < 500, f"got {s_ex_bare}")
        s_ex_ok, _, _ = request(inst.port, {"method": "GET", "path": "/search/?id=1%20UNION%20SELECT%201"})
        results.check("exclusions: NG-003 allowed on GET /search/", s_ex_ok != 403 and s_ex_ok < 500, f"got {s_ex_ok}")
        s_ex_sub, _, _ = request(inst.port, {"method": "GET", "path": "/search/results?id=1%20UNION%20SELECT%201"})
        results.check("exclusions: NG-003 allowed on GET /search/results", s_ex_sub != 403 and s_ex_sub < 500, f"got {s_ex_sub}")
        s_ex_sib, _, _ = request(inst.port, {"method": "GET", "path": "/search-admin?id=1%20UNION%20SELECT%201"})
        results.check("exclusions: NG-003 still blocks on /search-admin", s_ex_sib == 403, f"got {s_ex_sib}")
        s_ex_other, _, _ = request(inst.port, {"method": "GET", "path": "/other/?id=1%20UNION%20SELECT%201"})
        results.check("exclusions: NG-003 still blocks on /other/", s_ex_other == 403, f"got {s_ex_other}")
        s_ex_rule, _, _ = request(inst.port, {"method": "GET", "path": "/search/?q=%3Cscript%3Ealert(1)"})
        results.check("exclusions: NG-007 still blocks on /search/", s_ex_rule == 403, f"got {s_ex_rule}")
        s_ex_method, _, _ = request(inst.port, {"method": "POST", "path": "/search/?id=1%20UNION%20SELECT%201"})
        results.check("exclusions: NG-003 still blocks on POST /search/", s_ex_method == 403, f"got {s_ex_method}")
        s_ex_host_ok, _, _ = request(inst.port, {"method": "GET", "path": "/docs/page?q=<script>alert(1)", "headers": {"Host": "excluded.example"}})
        results.check("exclusions: NG-007 allowed on excluded.example /docs/", s_ex_host_ok != 403 and s_ex_host_ok < 500, f"got {s_ex_host_ok}")
        s_ex_host_no, _, _ = request(inst.port, {"method": "GET", "path": "/docs/page?q=<script>alert(1)", "headers": {"Host": "other.example"}})
        results.check("exclusions: NG-007 still blocks on other.example /docs/", s_ex_host_no == 403, f"got {s_ex_host_no}")

        print("[registry] negatives full-current, positives isolated per rule")
        inst.set_includes(core_maps, core_server, mode_default, empty_excl); inst.reload()
        run_cases(inst, registry_cases(core_rules, positives=False), False, results, "registry/core-negatives")
        for rule in core_rules:
            inst.set_includes(build_mod.render_nginx_maps([rule], version, optional=False),
                              build_mod.render_nginx_server([rule], version, optional=False),
                              mode_default, empty_excl)
            inst.reload()
            run_cases(inst, registry_cases([rule], negatives=False), True, results, f"registry/core-isolated:{rule['id']}")

        print("[bots] core + bots includes")
        inst.set_includes(core_maps + "\n" + bots_maps, core_server + "\n" + bots_server, mode_default, empty_excl)
        inst.reload()
        run_cases(inst, fixtures["bots_block"], True, results, "bots/block")
        run_cases(inst, fixtures["bots_allow"], False, results, "bots/allow")
        run_cases(inst, registry_cases(bots_rules, positives=False), False, results, "registry/bots-negatives")
        for rule in bots_rules:
            inst.set_includes(core_maps + "\n" + build_mod.render_nginx_maps([rule], version, optional=True),
                              core_server + "\n" + build_mod.render_nginx_server([rule], version, optional=True),
                              mode_default, empty_excl)
            inst.reload()
            run_cases(inst, registry_cases([rule], negatives=False), True, results, f"registry/bots-isolated:{rule['id']}")

        print("[cookie] core + cookie includes")
        inst.set_includes(core_maps + "\n" + cookie_maps, core_server + "\n" + cookie_server, mode_default, empty_excl)
        inst.reload()
        run_cases(inst, fixtures["cookie_block"], True, results, "cookie/block")
        run_cases(inst, fixtures["cookie_allow"], False, results, "cookie/allow")
        run_cases(inst, registry_cases(cookie_rules, positives=False), False, results, "registry/cookie-negatives")
        for rule in cookie_rules:
            inst.set_includes(core_maps + "\n" + build_mod.render_nginx_maps([rule], version, optional=True),
                              core_server + "\n" + build_mod.render_nginx_server([rule], version, optional=True),
                              mode_default, empty_excl)
            inst.reload()
            run_cases(inst, registry_cases([rule], negatives=False), True, results, f"registry/cookie-isolated:{rule['id']}")

        print("[hardening] core + hardening snippet")
        inst.set_includes(core_maps, core_server + "\n" + hardening_conf, mode_default, empty_excl)
        inst.reload()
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
        status, _, _ = request(inst.port, {"method": "GET", "path": "/.env.example"})
        results.check("hardening: .env.example stays public (404 on fixture site)", status != 403, f"got {status}")
        status, _, _ = request(inst.port, {"method": "GET", "path": "/.env.example.secret"})
        results.check("hardening: .env.example.secret denied", status == 403, f"got {status}")

        print("[installer] automated scripts/install_nginx.py round-trip with real nginx -t")
        inst_dir = workdir / "install-test"
        inst_dir.mkdir(exist_ok=True)
        ng_conf = inst_dir / "nginx.conf"
        orig_ng_conf = (
            f"pid {(inst_dir / 'nginx.pid').as_posix()};\n"
            f"error_log {(inst_dir / 'err.log').as_posix()} warn;\n"
            "events { worker_connections 16; }\n"
            "http {\n"
            f"    access_log {(inst_dir / 'access.log').as_posix()};\n"
            "    server {\n"
            f"        listen 127.0.0.1:{free_port()};\n"
            "        server_name _;\n"
            "        location / { return 200 'ok'; }\n"
            "    }\n"
            "}\n"
        )
        ng_conf.write_text(orig_ng_conf, encoding="utf-8")
        install_nginx_mod.install_nginx(
            ng_conf, install_dir=inst_dir / "naab-gate",
            with_bots=True, with_cookie=True, with_hardening=True, with_logging=True,
            log_path=(inst_dir / "sec.jsonl").as_posix(),
            binary=str(binary), apply=True, reload_nginx=False)
        st = install_nginx_mod.status_nginx(ng_conf)
        results.check("install_nginx: install + nginx -t PASS",
                      st["http_installed"] and st["server_installed"] and not st["malformed"],
                      str(st))
        install_nginx_mod.remove_nginx(ng_conf, binary=str(binary), apply=True, reload_nginx=False)
        results.check("install_nginx: remove round-trip byte-exact",
                      ng_conf.read_text(encoding="utf-8") == orig_ng_conf,
                      "config mismatch after remove")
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
        print("--- nginx error log (tail) ---")
        print(inst.error_tail(50))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
