"""Manage a throwaway local Apache 2.4 process for integration tests.

Works with:
  - Windows Apache Lounge binaries (httpd.exe, modules beside it)
  - Linux apache2/httpd packages (Debian/Ubuntu or Fedora style module dirs)
The harness writes a minimal httpd.conf, points DocumentRoot at a temp
site, starts the server on a free loopback port, and stops it cleanly.
"""
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

MODULE_CANDIDATES = {
    "rewrite": "mod_rewrite.so",
    "headers": "mod_headers.so",
    "dir": "mod_dir.so",
    "mime": "mod_mime.so",
    "authz_core": "mod_authz_core.so",
    "authz_host": "mod_authz_host.so",
    "setenvif": "mod_setenvif.so",
    "env": "mod_env.so",
    "log_config": "mod_log_config.so",
}
LINUX_MODULE_DIRS = ["/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules"]
MPM_CANDIDATES = ["mod_mpm_event.so", "mod_mpm_worker.so", "mod_mpm_prefork.so"]


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_binary(explicit=None):
    if explicit:
        return pathlib.Path(explicit)
    for name in ("httpd", "apache2"):
        found = shutil.which(name)
        if found:
            return pathlib.Path(found)
    return None


def module_lines(binary):
    """Return LoadModule lines for modules available next to the binary/Linux dirs."""
    lines = []
    exe_dir = binary.resolve().parent
    win_dir = exe_dir.parent / "modules"  # Apache24/modules when binary is Apache24/bin/httpd.exe
    dirs = [win_dir, exe_dir] + [pathlib.Path(d) for d in LINUX_MODULE_DIRS]
    for _name, filename in MODULE_CANDIDATES.items():
        for d in dirs:
            candidate = d / filename
            if candidate.is_file():
                lines.append(f'LoadModule {filename[4:-3]}_module "{candidate}"')
                break
    # Exactly one MPM (Linux packages ship several .so files; loading two fails).
    for filename in MPM_CANDIDATES:
        found = next((d / filename for d in dirs if (d / filename).is_file()), None)
        if found:
            lines.append(f'LoadModule {filename[4:-3]}_module "{found}"')
            break
    return lines


class ApacheInstance:
    def __init__(self, binary, workdir):
        self.binary = pathlib.Path(binary)
        self.workdir = pathlib.Path(workdir)
        self.docroot = self.workdir / "docroot"
        self.port = free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.pidfile = self.workdir / "httpd.pid"
        self.error_log = self.workdir / "error.log"
        self.conf = self.workdir / "httpd-test.conf"
        self.proc = None
        self._stdout_file = None
        self.server_root = self.workdir / "server-root"

    def prepare(self):
        self.docroot.mkdir(parents=True, exist_ok=True)
        (self.docroot / "index.html").write_text("<html>naab-gate-test-site</html>\n", encoding="utf-8")
        (self.server_root / "logs").mkdir(parents=True, exist_ok=True)
        # Debian/Ubuntu Apache fails to start (AH01597) when mod_mime is loaded
        # but ServerRoot/mime.types is absent (throwaway ServerRoot on Linux).
        # Ship a test-local TypesConfig instead of depending on the host's
        # /etc/mime.types. (Audit P1, 2026-12-18.)
        self.mime_types = self.workdir / "mime.types"
        self.mime_types.write_text(
            "text/html html htm\ntext/plain txt\ntext/css css\n"
            "application/javascript js\napplication/json json\n"
            "image/jpeg jpg jpeg\nimage/png png\nimage/gif gif\nimage/svg+xml svg\n"
            "application/zip zip\napplication/pdf pdf\n",
            encoding="utf-8")
        is_windows_binary = self.binary.suffix.lower() == ".exe"
        # On Windows the distributed tree is a complete ServerRoot; elsewhere
        # point ServerRoot at the throwaway dir (modules are loaded by path).
        server_root = self.binary.resolve().parent.parent if is_windows_binary else self.server_root
        loads = "\n".join(module_lines(self.binary))
        runtime_lines = "" if is_windows_binary else (
            f'DefaultRuntimeDir "{self.workdir}"\nMutex pthread\n')
        conf = f"""
ServerRoot "{server_root}"
ServerName 127.0.0.1
DirectoryIndex index.html
Listen 127.0.0.1:{self.port}
PidFile "{self.pidfile}"
ErrorLog "{self.error_log}"
LogLevel {os.environ.get("NAAB_GATE_APACHE_LOGLEVEL", "warn") if os.environ.get("NAAB_GATE_APACHE_LOGLEVEL", "warn") in ("emerg","alert","crit","error","warn","notice","info","debug") else "warn"}
Timeout 15
LimitRequestLine 65536
DocumentRoot "{self.docroot}"
TypesConfig "{self.mime_types}"
{runtime_lines}{loads}
<Directory "{self.docroot}">
    AllowOverride All
    Options FollowSymLinks
    Require all granted
</Directory>
"""
        self.conf.write_text(conf, encoding="utf-8")
        return self

    def set_htaccess(self, content):
        target = self.docroot / ".htaccess"
        if content:
            target.write_text(content.replace("\r\n", "\n"), encoding="utf-8")
        elif target.exists():
            target.unlink()

    def start(self):
        args = [str(self.binary), "-f", str(self.conf)]
        if sys.platform.startswith("linux"):
            args += ["-DFOREGROUND"]
        # stdout to a file, not a PIPE nobody drains (full pipe blocks server).
        self._stdout_file = open(self.workdir / "httpd-stdout.log", "wb")
        self.proc = subprocess.Popen(args, stdout=self._stdout_file,
                                     stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"Apache exited early rc={self.proc.returncode}\n"
                    f"--- error log tail ---\n{self.error_log_tail(40)}")
            try:
                with urllib.request.urlopen(self.base_url + "/", timeout=2) as r:
                    body = r.read()
                    # Identity check: a foreign process that won the free-port
                    # race (or an error page) must not count as "ready".
                    if r.status == 200 and b"naab-gate-test-site" in body:
                        return self
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError(
            "Apache did not become ready within 30s\n"
            f"--- error log tail ---\n{self.error_log_tail(40)}")

    def stop(self):
        # Linux/apache2 daemonizes despite -DFOREGROUND in some packaging; kill by pidfile.
        if self.pidfile.exists():
            try:
                pid = int(self.pidfile.read_text(encoding="utf-8").strip().splitlines()[0])
            except Exception:
                pid = None
            if pid:
                try:
                    os.kill(pid, 15)
                    time.sleep(0.5)
                except OSError:
                    pass
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=10)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        if self._stdout_file is not None:
            try:
                self._stdout_file.close()
            except OSError:
                pass
            self._stdout_file = None

    def error_log_tail(self, lines=40):
        if self.error_log.exists():
            return "\n".join(self.error_log.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
        return ""
