#!/usr/bin/env python3
"""Integration tests: real Nginx + generated NaaB Gate maps/server includes.

Usage:
  python tests/integration/run_nginx_tests.py [--binary PATH_TO_NGINX]
Without --binary, nginx is auto-detected on PATH.

Phases swap the included maps/server files and reload nginx (graceful),
mirroring tests/integration/run_apache_tests.py coverage for the Apache
edition: baseline, core fixtures, registry negatives (full ruleset),
registry positives isolated per-rule, bots module, hardening snippet.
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
        self.maps_file = self.workdir / "current-maps.conf"
        self.server_file = self.workdir / "current-server.conf"
        self.error_log = self.workdir / "error.log"
        self.proc = None

    def prepare(self):
        self.docroot.mkdir(parents=True, exist_ok=True)
        (self.docroot / "index.html").write_text("<html>naab-gate-nginx-test</html>\n", encoding="utf-8")
        self.prefix.mkdir(parents=True, exist_ok=True)
        (self.prefix / "logs").mkdir(parents=True, exist_ok=True)
        for d in ("client_body_temp", "proxy_temp", "fastcgi_temp", "scgi_temp", "uwsgi_temp"):
            (self.prefix / "temp" / d).mkdir(parents=True, exist_ok=True)
        mime_candidates = [
            self.binary.resolve().parent.parent / "conf" / "mime.types",
            pathlib.Path("/etc/nginx/mime.types"),
        ]
        mime_line = ""
        for cand in mime_candidates:
            if cand.exists():
                mime_line = f'include "{cand}";'
                break
        conf = f"""
pid {self.prefix.as_posix()}/nginx.pid;
error_log {self.error_log.as_posix()} warn;
daemon off;
worker_processes 1;
events {{ worker_connections 64; }}
http {{
    {mime_line}
    client_header_buffer_size 32k;
    large_client_header_buffers 4 32k;
    log_format naabgate "$time_iso8601 $request_method $request_uri $status $naab_rule";
    access_log {self.workdir.as_posix()}/access.log naabgate;
    include "{self.maps_file.as_posix()}";
    server {{
        listen 127.0.0.1:{self.port};
        server_name _;
        set $naab_rule "";
        root "{self.docroot.as_posix()}";
        index index.html;
        include "{self.server_file.as_posix()}";
        location / {{ try_files $uri =404; }}
    }}
}}
"""
        self.conf.write_text(conf, encoding="utf-8")
        self.maps_file.write_text("# empty (baseline)\n", encoding="utf-8")
        self.server_file.write_text("# empty (baseline)\n", encoding="utf-8")
        return self

    def set_includes(self, maps_text, server_text):
        self.maps_file.write_text(maps_text, encoding="utf-8")
        self.server_file.write_text(server_text, encoding="utf-8")

    def _signal(self, sig, check=False):
        proc = subprocess.run([str(self.binary), "-s", sig, "-c", str(self.conf), "-p", str(self.prefix)],
                              capture_output=True, text=True, timeout=30)
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"nginx -s {sig} failed rc={proc.returncode}: {proc.stderr or proc.stdout}\n{self.error_tail()}")
        return proc

    def reload(self):
        self._signal("reload", check=True)
        time.sleep(0.8)

    def start(self):
        self.proc = subprocess.Popen(
            [str(self.binary), "-c", str(self.conf), "-p", str(self.prefix)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out = self.proc.stdout.read() if self.proc.stdout else b""
                raise RuntimeError(f"nginx exited early rc={self.proc.returncode}: {out[:1500]!r}\n{self.error_tail()}")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                conn.request("GET", "/")
                resp = conn.getresponse(); resp.read(); conn.close()
                return self  # any HTTP response means the server is answering
            except Exception:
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
        status, _h, _b = request(inst.port, case)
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
    parser = argparse.ArgumentParser()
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
    core_rules = [r for r in registry["rules"] if r["module"] == "core" and r["default_enabled"]]
    bots_rules = [r for r in registry["rules"] if r["module"] == "bots"]
    core_maps = (DIST_NGINX / "naab-gate-maps.conf").read_text(encoding="utf-8")
    core_server = (DIST_NGINX / "naab-gate-server.conf").read_text(encoding="utf-8")
    bots_maps = (DIST_NGINX / "naab-gate-bots-maps.conf").read_text(encoding="utf-8")
    bots_server = (DIST_NGINX / "naab-gate-bots-server.conf").read_text(encoding="utf-8")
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

        print("[core] dist maps+server includes")
        inst.set_includes(core_maps, core_server); inst.reload()
        run_cases(inst, fixtures["core_block"], True, results, "core/block")
        # CONNECT is rejected by the server core before rewrite-phase rules on
        # both engines, but with different statuses (Apache 400, Nginx 405).
        # The shared fixture asserts Apache's 400; accept either here — what
        # matters is that it is not a 403 from a NaaB Gate rule.
        core_allow = [dict(c) for c in fixtures["core_allow"]]
        for c in core_allow:
            if c["method"] == "CONNECT":
                c["expect_status"] = [400, 405]
        run_cases(inst, core_allow, False, results, "core/allow")

        print("[registry] negatives full-current, positives isolated per rule")
        run_cases(inst, registry_cases(core_rules, positives=False), False, results, "registry/core-negatives")
        for rule in core_rules:
            inst.set_includes(build_mod.render_nginx_maps([rule], version, optional=False),
                              build_mod.render_nginx_server([rule], version, optional=False))
            inst.reload()
            run_cases(inst, registry_cases([rule], negatives=False), True, results, f"registry/core-isolated:{rule['id']}")

        print("[bots] core + bots includes")
        inst.set_includes(core_maps + "\n" + bots_maps, core_server + "\n" + bots_server); inst.reload()
        run_cases(inst, fixtures["bots_block"], True, results, "bots/block")
        run_cases(inst, fixtures["bots_allow"], False, results, "bots/allow")
        run_cases(inst, registry_cases(bots_rules, positives=False), False, results, "registry/bots-negatives")
        for rule in bots_rules:
            inst.set_includes(core_maps + "\n" + build_mod.render_nginx_maps([rule], version, optional=True),
                              core_server + "\n" + build_mod.render_nginx_server([rule], version, optional=True))
            inst.reload()
            run_cases(inst, registry_cases([rule], negatives=False), True, results, f"registry/bots-isolated:{rule['id']}")

        print("[hardening] core + hardening snippet")
        inst.set_includes(core_maps, core_server + "\n" + hardening_conf); inst.reload()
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
