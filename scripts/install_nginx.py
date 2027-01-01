#!/usr/bin/env python3
"""Safe automated NaaB Gate installer for Nginx.

Features:
  - Configuration discovery (detects nginx binary and active nginx.conf via
    `nginx -V` or common Linux paths; supports explicit --nginx-conf / --server-conf).
  - Brace-, comment-, and quote-aware parser for locating http {} and server {}
    closing boundaries without fragile regex rewriting.
  - Dry-run by default: `install` / `remove` print the plan and touch nothing
    unless --yes is passed.
  - Read-only operations (`discover`, `status`, dry-run) require no root privileges.
  - Copies generated files into --install-dir and inserts strictly marked include
    blocks (# BEGIN NAAB GATE NGINX ... / # END NAAB GATE NGINX ...).
  - Refuses UTF-8 BOM, mixed LF/CRLF/CR line endings, duplicate installations,
    and malformed/orphan/nested NaaB Gate Nginx markers (fail closed).
  - Timestamped backups + atomic writes (fsync + os.replace, mode-preserving,
    0644 for new files, symlink-safe).
  - Runs `nginx -t` after applying; automatically rolls back all modified and
    newly created files if validation fails.
  - Never reloads Nginx implicitly: pass --reload explicitly (only runs after
    `nginx -t` succeeds).
  - The dry-run plan lists every install-dir file that would be created or
    overwritten. A customized naab-gate-mode.conf / exclusions map already
    in the install dir is PRESERVED on reinstall (upgrade = remove +
    install) unless --force is passed; the plan says so explicitly.
  - Only the FIRST http-context server {} block receives the SERVER
    include; the plan warns when more server blocks exist.
  - An explicit --binary must identify as nginx (`-v` output containing
    'nginx'); /bin/true and friends are rejected.

Usage:
  python scripts/install_nginx.py discover [--binary PATH] [--nginx-conf PATH]
  python scripts/install_nginx.py status   --nginx-conf PATH [--server-conf PATH]
  python scripts/install_nginx.py install  --nginx-conf PATH [--server-conf PATH]
                                           [--install-dir DIR] [--with-bots] [--with-cookie]
                                           [--with-hardening] [--with-logging]
                                           [--binary PATH] [--yes] [--reload]
  python scripts/install_nginx.py remove   --nginx-conf PATH [--server-conf PATH]
                                           [--binary PATH] [--yes] [--reload]
  python scripts/install_nginx.py verify   --nginx-conf PATH [--binary PATH]
"""
import argparse
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST_NGINX = ROOT / "dist" / "nginx"
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
UTF8_BOM = b"\xef\xbb\xbf"

CORE_HTTP_FILES = [
    "naab-gate-mode.conf",
    "naab-gate-maps.conf",
    "naab-gate-exclusions-maps.conf",
]
CORE_SERVER_FILES = ["naab-gate-server.conf"]
BOTS_HTTP_FILES = ["naab-gate-bots-maps.conf"]
BOTS_SERVER_FILES = ["naab-gate-bots-server.conf"]
COOKIE_HTTP_FILES = ["naab-gate-cookie-maps.conf"]
COOKIE_SERVER_FILES = ["naab-gate-cookie-server.conf"]
HARDENING_SERVER_FILES = ["naab-gate-hardening.conf"]
LOGGING_HTTP_FILES = ["naab-gate-logging.conf"]
# Files a user legitimately customizes in the install dir (mode map,
# compiled exclusions). On reinstall they are preserved when their
# content differs from the shipped default, unless --force is given.
PRESERVE_FILES = {"naab-gate-mode.conf", "naab-gate-exclusions-maps.conf"}

COMMON_NGINX_CONFS = [
    "/etc/nginx/nginx.conf",
    "/usr/local/etc/nginx/nginx.conf",
    "/usr/local/nginx/conf/nginx.conf",
]

STRICT_MARKER_RE = re.compile(
    r"^[ \t]*# (BEGIN|END) NAAB GATE NGINX(?: (?P<rest>\S.*))?$")
_VERSION = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
BEGIN_RE = re.compile(rf"^(?P<version>{_VERSION}) \[(?P<slot>HTTP|SERVER)\]$")
END_RE = re.compile(rf"^(?P<version>{_VERSION})$")


class NginxInstallError(Exception):
    pass


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _version():
    try:
        data = json.loads(REGISTRY.read_text(encoding="utf-8"),
                          object_pairs_hook=_reject_duplicate_keys)
        version = data["registry_version"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise NginxInstallError(f"cannot read registry version from {REGISTRY}: {exc}") from exc
    if not isinstance(version, str) or not re.fullmatch(_VERSION, version):
        raise NginxInstallError(
            f"registry_version {version!r} in {REGISTRY} is not a clean "
            "semver token; refusing to embed it in generated markers")
    return version


def _same_file(a, b):
    """True when two paths name the same file (symlink/relative alias)."""
    a, b = pathlib.Path(a), pathlib.Path(b)
    try:
        if a.exists() and b.exists():
            return os.path.samefile(a, b)
    except OSError:
        pass
    return a.resolve() == b.resolve()


def find_nginx_binary(explicit=None):
    if explicit:
        # An explicit --binary that does not resolve is a hard error, never
        # a silent downgrade to "skip nginx -t / reload" with exit 0.
        p = pathlib.Path(explicit)
        candidate = p if p.is_file() else None
        if candidate is None and "/" not in explicit and "\\" not in explicit:
            found = shutil.which(explicit)
            candidate = pathlib.Path(found) if found else None
        if candidate is None or not os.access(candidate, os.X_OK):
            raise NginxInstallError(
                f"--binary {explicit!r} is not an executable file; "
                "refusing to continue without nginx -t validation")
        # Identity check: an executable that is not nginx (e.g. /bin/true)
        # would make `nginx -t` a no-op success and silently skip real
        # validation. Real nginx prints "nginx version: ..." for -v.
        try:
            proc = subprocess.run([str(candidate), "-v"],
                                  capture_output=True, text=True, timeout=10)
            out = (proc.stdout or "") + (proc.stderr or "")
        except (OSError, subprocess.SubprocessError) as exc:
            raise NginxInstallError(
                f"--binary {explicit!r} could not be run for identity check: {exc}") from exc
        if "nginx" not in out.lower():
            raise NginxInstallError(
                f"--binary {explicit!r} does not identify as nginx "
                f"(-v output: {out.strip()[:80]!r}); refusing to treat it as "
                "the nginx binary for -t validation/reload")
        return str(candidate)
    found = shutil.which("nginx")
    if found:
        return found
    for cand in ("/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx"):
        if pathlib.Path(cand).exists():
            return cand
    return None


def discover_nginx_conf(binary=None, explicit=None):
    if explicit:
        return pathlib.Path(explicit)
    if binary:
        try:
            proc = subprocess.run([binary, "-V"], capture_output=True, text=True, timeout=10)
            out = (proc.stderr or "") + (proc.stdout or "")
            m = re.search(r"--conf-path=(\S+)", out)
            if m and pathlib.Path(m.group(1)).exists():
                return pathlib.Path(m.group(1))
        except (OSError, subprocess.SubprocessError):
            pass
    for cand in COMMON_NGINX_CONFS:
        if pathlib.Path(cand).exists():
            return pathlib.Path(cand)
    return None


def _read(path):
    path = pathlib.Path(path)
    if not path.exists():
        raise NginxInstallError(f"configuration file does not exist: {path}")
    if not path.is_file():
        raise NginxInstallError(f"configuration path is not a regular file: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise NginxInstallError(f"cannot read {path}: {exc}") from exc
    if raw.startswith(UTF8_BOM):
        raise NginxInstallError(
            f"{path} starts with a UTF-8 BOM; remove the BOM (save as UTF-8 without BOM) and re-run.")
    crlf_count = raw.count(b"\r\n")
    if (crlf_count and raw.count(b"\n") != crlf_count) or b"\r" in raw.replace(b"\r\n", b""):
        raise NginxInstallError(
            f"{path} mixes line endings (LF/CRLF/CR); normalize to one line-ending style and re-run.")
    eol = "\r\n" if crlf_count else "\n"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NginxInstallError(f"{path} is not valid UTF-8: {exc}") from exc
    return text.replace("\r\n", "\n"), eol


def _write_atomic(path, text_lf, eol):
    path = pathlib.Path(path)
    payload = text_lf.replace("\n", eol).encode("utf-8")
    # Resolve symlinks so replacement stays atomic on the symlink target
    # while preserving the symlink itself.
    target = path.resolve() if path.is_symlink() else path
    tmp_path = None
    try:
        tmp_dir = _backup_dir(target)
        if tmp_dir.name == ".naabgate-backups":
            tmp_dir.mkdir(parents=True, exist_ok=True)
        elif not tmp_dir.is_dir():
            raise NginxInstallError(
                f"cannot write {path}: directory {tmp_dir} does not exist")
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".naabgate-{target.name}.", suffix=".tmp",
            dir=str(tmp_dir))
        tmp_path = pathlib.Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if target.exists():
            shutil.copymode(target, tmp_path)
        else:
            os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise NginxInstallError(f"cannot write {path}: {exc}") from exc


def _backup_dir(path):
    """Directory for backups/temp files. Debian/Ubuntu include
    /etc/nginx/sites-enabled/* with a bare glob, so a backup or temp file
    left in that directory becomes live configuration (duplicate server
    blocks). Keep them in a sibling .naabgate-backups/ directory instead."""
    given_parent = pathlib.Path(path).parent
    resolved_parent = pathlib.Path(path).resolve().parent
    # Either spelling counts: sites-enabled may be a symlink to a
    # differently-named directory that nginx still globs as
    # sites-enabled/*, and the resolved dir may be named sites-enabled
    # while the given path is not.
    if "sites-enabled" in (given_parent.name, resolved_parent.name):
        return resolved_parent.parent / ".naabgate-backups"
    return given_parent


def _backup(path):
    path = pathlib.Path(path)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    backup_dir = _backup_dir(path)
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise NginxInstallError(f"cannot create backup directory {backup_dir}: {exc}") from exc
    for attempt in range(100):
        suffix = f".naabgate-backup-{stamp}" + (f"-{attempt}" if attempt else "")
        dst = backup_dir / (path.name + suffix)
        try:
            fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            continue  # collision or pre-planted symlink: never follow/overwrite
        except OSError as exc:
            raise NginxInstallError(f"cannot create backup for {path}: {exc}") from exc
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(path.read_bytes())
                fh.flush()
                os.fsync(fh.fileno())
            shutil.copymode(path, dst)
        except OSError as exc:
            try:
                dst.unlink()  # never leave a partial/empty backup behind
            except OSError:
                pass
            raise NginxInstallError(f"cannot create backup for {path}: {exc}") from exc
        return dst
    raise NginxInstallError(f"cannot create backup for {path}: backup name collisions")


def _is_marker_candidate(line):
    stripped = line.lstrip(" \t")
    if not stripped.startswith("#"):
        return False
    tokens = [t.upper() for t in re.findall(r"[A-Za-z]+", stripped[1:])]
    return (len(tokens) >= 4
            and tokens[0].startswith(("BEGIN", "END"))
            and tokens[1].startswith("NAAB")
            and tokens[2].startswith("GATE")
            and tokens[3].startswith("NGINX"))


def find_managed_blocks(text):
    """Parse all '# BEGIN/END NAAB GATE NGINX ...' blocks strictly."""
    blocks = []
    seen_slots = set()
    current = None  # (slot, version, start)
    offset = 0
    for line in text.splitlines(keepends=True):
        raw = line.rstrip("\r\n")
        m = None
        if _is_marker_candidate(raw):
            m = STRICT_MARKER_RE.match(raw)
            if not m:
                raise NginxInstallError(
                    f"malformed near-match marker line {raw.strip()!r}; refusing to modify")
        line_end = offset + len(line)
        if m:
            action, rest = m.group(1), (m.group("rest") or "").strip()
            if action == "BEGIN":
                bm = BEGIN_RE.fullmatch(rest)
                if not bm:
                    raise NginxInstallError(
                        f"unknown BEGIN marker line {raw.strip()!r}; refusing to modify")
                slot, ver = bm.group("slot"), bm.group("version")
                if current is not None:
                    raise NginxInstallError(
                        f"nested BEGIN ({slot}) inside {current[0]} block; refusing to modify")
                if slot in seen_slots:
                    raise NginxInstallError(
                        f"duplicate {slot} managed block; refusing to modify")
                seen_slots.add(slot)
                current = (slot, ver, offset)
            else:
                if current is None:
                    raise NginxInstallError(
                        f"orphan END marker line {raw.strip()!r}; refusing to modify")
                em = END_RE.fullmatch(rest)
                if not em or em.group("version") != current[1]:
                    raise NginxInstallError(
                        f"mismatched END marker line {raw.strip()!r} "
                        f"(expected {current[1]}); refusing to modify")
                blocks.append({
                    "slot": current[0],
                    "version": current[1],
                    "start": current[2],
                    "end": line_end,
                })
                current = None
        offset = line_end
    if current is not None:
        raise NginxInstallError(
            f"unterminated {current[0]} managed block at end of file; refusing to modify")
    return blocks


def find_top_level_blocks(text, directive_name):
    """Return list of (open_brace_idx, close_brace_idx, indent) for Nginx blocks.

    Skips # comments and single/double-quoted strings (respecting backslash
    escapes) so braces inside comments/regexes never corrupt block matching.
    """
    results = []
    n = len(text)
    i = 0
    depth = 0
    in_single = False
    in_double = False
    token_buf = []
    stack = []  # (name, open_idx, line_indent)
    line_start = 0

    while i < n:
        ch = text[i]
        if ch == "\n":
            # Do NOT clear token_buf: Allman-style configs put the '{'
            # on the next line ("http\n{...}"), and the directive name
            # must survive the newline. ';', '{' and '}' clear it.
            line_start = i + 1
            i += 1
            continue
        if in_single:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "{":
            header = "".join(token_buf).strip()
            first_word = header.split()[0] if header.split() else ""
            raw_line = text[line_start:i]
            indent = raw_line[:len(raw_line) - len(raw_line.lstrip(" \t"))]
            parent = stack[-1][0] if stack else ""
            stack.append((first_word, i, indent, depth, parent))
            token_buf.clear()
            depth += 1
            i += 1
            continue
        if ch == "}":
            depth -= 1
            if stack:
                name, open_idx, indent, open_depth, parent = stack.pop()
                if name == directive_name:
                    results.append((open_idx, i, indent, open_depth, parent))
            token_buf.clear()
            i += 1
            continue
        if ch == ";":
            token_buf.clear()
            i += 1
            continue
        token_buf.append(ch)
        i += 1
    return results


def _detect_duplicates(text):
    hits = []
    needles = (
        "naab-gate-maps.conf",
        "naab-gate-server.conf",
        "naab-gate-mode.conf",
        "naab-gate-exclusions-maps.conf",
        "naab-gate-bots-maps.conf",
        "naab-gate-bots-server.conf",
        "naab-gate-cookie-maps.conf",
        "naab-gate-cookie-server.conf",
        "naab-gate-hardening.conf",
        "naab-gate-logging.conf",
    )
    # Join continuation lines so a split `include\n /path;` is still seen;
    # strip comments first so commented-out includes do not false-positive.
    uncommented = "\n".join(
        line for line in text.splitlines() if not line.lstrip(" \t").startswith("#"))
    for m in re.finditer(r"(?s)\binclude\s+([^;]+);", uncommented):
        stmt = m.group(1)
        for needle in needles:
            if needle in stmt and needle not in hits:
                hits.append(needle)
        # Glob include covering an install dir (e.g. include /etc/nginx/naab-gate/*.conf;)
        if re.search(r"naab-gate[^;\s]*/\*", stmt) and "naab-gate/*.conf (glob)" not in hits:
            hits.append("naab-gate/*.conf (glob)")
    return hits


def _validate_log_path(log_path):
    if not isinstance(log_path, str) or not log_path.strip():
        raise NginxInstallError("log_path must be a non-empty string")
    if any(ch in log_path for ch in "\r\n\t \"';#${}`") or \
            any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in log_path):
        raise NginxInstallError(
            f"invalid log_path {log_path!r} (contains whitespace, quote, ';', '#', '$', brace, or control char)")


def _validate_install_dir(install_dir):
    """install_dir is interpolated into `include <dir>/...;` lines, so it
    must be an absolute path free of config-injection characters."""
    text = str(install_dir)
    if any(ch in text for ch in "\r\n\t \"';#${}") or \
            any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text):
        raise NginxInstallError(
            f"invalid --install-dir {text!r} (contains whitespace or config-injection characters)")
    path = pathlib.Path(text)
    if not path.is_absolute():
        # Nginx resolves relative includes against its prefix, not the cwd
        # the files were written to: absolutize so both agree.
        path = (pathlib.Path.cwd() / path).resolve()
    # The resolved path is what gets interpolated into include lines:
    # a cwd containing a space/semicolon must not smuggle injection
    # characters past the check on the given text.
    resolved = path.as_posix()
    if any(ch in resolved for ch in "\r\n\t \"';#${}") or \
            any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in resolved):
        raise NginxInstallError(
            f"invalid --install-dir {text!r}: resolved path {resolved!r} "
            "contains whitespace or config-injection characters")
    if path.exists() and not path.is_dir():
        raise NginxInstallError(f"--install-dir {text!r} exists and is not a directory")
    return path


def _build_http_block(version, install_dir, with_bots, with_logging, with_cookie=False):
    idir = pathlib.Path(install_dir).as_posix().rstrip("/")
    lines = [f"# BEGIN NAAB GATE NGINX {version} [HTTP]"]
    for name in CORE_HTTP_FILES:
        lines.append(f"    include {idir}/{name};")
    if with_bots:
        for name in BOTS_HTTP_FILES:
            lines.append(f"    include {idir}/{name};")
    if with_cookie:
        for name in COOKIE_HTTP_FILES:
            lines.append(f"    include {idir}/{name};")
    if with_logging:
        for name in LOGGING_HTTP_FILES:
            lines.append(f"    include {idir}/{name};")
    lines.append(f"    # END NAAB GATE NGINX {version}")
    return "\n".join(lines) + "\n"


def _build_server_block(version, install_dir, with_bots, with_hardening, with_logging, log_path, indent="    ", with_cookie=False):
    _validate_log_path(log_path)
    idir = pathlib.Path(install_dir).as_posix().rstrip("/")
    inner = indent + "    "
    lines = [f"{inner}# BEGIN NAAB GATE NGINX {version} [SERVER]"]
    if with_logging:
        lines.append(f"{inner}access_log {log_path} naabgate_json if=$naab_log;")
    for name in CORE_SERVER_FILES:
        lines.append(f"{inner}include {idir}/{name};")
    if with_hardening:
        for name in HARDENING_SERVER_FILES:
            lines.append(f"{inner}include {idir}/{name};")
    if with_bots:
        for name in BOTS_SERVER_FILES:
            lines.append(f"{inner}include {idir}/{name};")
    if with_cookie:
        for name in COOKIE_SERVER_FILES:
            lines.append(f"{inner}include {idir}/{name};")
    lines.append(f"{inner}# END NAAB GATE NGINX {version}")
    return "\n".join(lines) + "\n"


def _insert_after_brace(text, open_idx, snippet):
    # Insert right after the opening '{' line so http{}-level log_format and
    # map definitions are always parsed BEFORE any server{} block inside http{}.
    after = open_idx + 1
    if after < len(text) and text[after] == "\n":
        return text[:after + 1] + snippet + text[after + 1:]
    return text[:after] + "\n" + snippet + text[after:]


def _insert_before_brace(text, close_idx, snippet):
    # Ensure snippet starts at its own line right before the closing brace.
    prefix = text[:close_idx]
    suffix = text[close_idx:]
    last_nl = prefix.rfind("\n")
    line_before = prefix[last_nl + 1:] if last_nl >= 0 else prefix
    if line_before.strip() == "":
        before = prefix[:last_nl + 1] if last_nl >= 0 else ""
        return before + snippet + line_before + suffix
    return prefix + "\n" + snippet + suffix


def _normalize_block_indent(block_text, indent):
    out = []
    for line in block_text.splitlines():
        out.append(indent + line.lstrip(" \t"))
    return "\n".join(out) + "\n"


def _remove_slot(text, slot):
    blocks = find_managed_blocks(text)
    target = next((b for b in blocks if b["slot"] == slot), None)
    if not target:
        return text, False
    start = target["start"]
    end = target["end"]
    return text[:start] + text[end:], True


def _run_nginx_test(binary, nginx_conf):
    try:
        proc = subprocess.run(
            [binary, "-t", "-c", str(nginx_conf)],
            capture_output=True, text=True, timeout=30)
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode == 0, output
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def _run_nginx_reload(binary, nginx_conf):
    try:
        proc = subprocess.run(
            [binary, "-s", "reload", "-c", str(nginx_conf)],
            capture_output=True, text=True, timeout=30)
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode == 0, output
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def _selected_dist_files(with_bots, with_hardening, with_logging, with_cookie=False):
    names = list(CORE_HTTP_FILES) + list(CORE_SERVER_FILES)
    if with_bots:
        names += BOTS_HTTP_FILES + BOTS_SERVER_FILES
    if with_cookie:
        names += COOKIE_HTTP_FILES + COOKIE_SERVER_FILES
    if with_hardening:
        names += HARDENING_SERVER_FILES
    if with_logging:
        names += LOGGING_HTTP_FILES
    # Preserve order, deduplicate.
    seen = set()
    return [n for n in names if not (n in seen or seen.add(n))]


def discover(binary=None, nginx_conf=None):
    found_bin = find_nginx_binary(binary)
    found_conf = discover_nginx_conf(found_bin, nginx_conf)
    info = {
        "binary": found_bin,
        "nginx_conf": str(found_conf) if found_conf else None,
        "http_blocks": 0,
        "server_blocks": 0,
        "managed_blocks": [],
        "existing_includes": [],
        "error": None,
    }
    if found_conf and found_conf.exists():
        try:
            text, _eol = _read(found_conf)
            info["http_blocks"] = len(find_top_level_blocks(text, "http"))
            info["server_blocks"] = len(find_top_level_blocks(text, "server"))
            info["managed_blocks"] = [
                {"slot": b["slot"], "version": b["version"]}
                for b in find_managed_blocks(text)
            ]
            info["existing_includes"] = _detect_duplicates(text)
        except NginxInstallError as exc:
            info["error"] = str(exc)
    return info


def install_nginx(nginx_conf, server_conf=None, install_dir="/etc/nginx/naab-gate",
                  with_bots=False, with_hardening=False, with_logging=False, with_cookie=False,
                  log_path="/var/log/nginx/naabgate-security.jsonl",
                  binary=None, apply=False, reload_nginx=False, force=False):
    if with_logging:
        _validate_log_path(log_path)
    nginx_conf = pathlib.Path(nginx_conf)
    server_path = pathlib.Path(server_conf) if server_conf else nginx_conf
    install_dir = _validate_install_dir(install_dir)
    version = _version()

    dist_files = _selected_dist_files(with_bots, with_hardening, with_logging, with_cookie)
    missing = [f for f in dist_files if not (DIST_NGINX / f).exists()]
    if missing:
        raise NginxInstallError(
            f"missing generated Nginx file(s) in {DIST_NGINX}: {missing}. Run python scripts/build.py.")

    http_text, http_eol = _read(nginx_conf)
    http_managed = find_managed_blocks(http_text)
    if any(b["slot"] == "HTTP" for b in http_managed):
        raise NginxInstallError(
            f"NaaB Gate HTTP block already installed in {nginx_conf}; refusing duplicate.")
    if _same_file(server_path, nginx_conf):
        srv_text, srv_eol, srv_managed = http_text, http_eol, http_managed
    else:
        srv_text, srv_eol = _read(server_path)
        srv_managed = find_managed_blocks(srv_text)
    if any(b["slot"] == "SERVER" for b in srv_managed):
        raise NginxInstallError(
            f"NaaB Gate SERVER block already installed in {server_path}; refusing duplicate.")

    dupes = _detect_duplicates(http_text) + (
        [] if _same_file(server_path, nginx_conf) else _detect_duplicates(srv_text))
    if dupes:
        raise NginxInstallError(
            f"existing unmanaged NaaB Gate include(s) found ({sorted(set(dupes))}); "
            "remove manual includes before using install_nginx.py.")

    http_blocks = find_top_level_blocks(http_text, "http")
    if len(http_blocks) != 1:
        raise NginxInstallError(
            f"expected exactly 1 http {{}} block in {nginx_conf}, found {len(http_blocks)}; "
            "use manual installation per docs/en/nginx.md.")
    _h_open, h_close, h_indent, _h_depth, _h_parent = http_blocks[0]
    if _h_depth != 0:
        raise NginxInstallError(
            f"http {{}} block in {nginx_conf} is nested inside another block; "
            "use manual installation per docs/en/nginx.md.")

    srv_blocks = find_top_level_blocks(srv_text, "server")
    # Only http-context (or file-root, for sites-enabled snippets) server
    # blocks are valid targets; a stream{}/mail{} server must never receive
    # the HTTP enforcement snippet.
    srv_blocks = [b for b in srv_blocks if b[4] in ("", "http")]
    if not srv_blocks:
        raise NginxInstallError(
            f"no http-context server {{}} block found in {server_path}; pass --server-conf pointing at a server config file.")
    _s_open, s_close, s_indent, _s_depth, _s_parent = srv_blocks[0]

    http_snippet = _normalize_block_indent(
        _build_http_block(version, install_dir, with_bots, with_logging, with_cookie), h_indent + "    ")
    srv_snippet = _normalize_block_indent(
        _build_server_block(version, install_dir, with_bots, with_hardening, with_logging, log_path, with_cookie=with_cookie),
        s_indent + "    ")

    if _same_file(server_path, nginx_conf):
        # Insert bottom-to-top so earlier offsets remain valid.
        # s_close (inside server{}) is always after h_open (opening http{).
        new_http_text = _insert_before_brace(http_text, s_close, srv_snippet)
        new_http_text = _insert_after_brace(new_http_text, _h_open, http_snippet)
        new_srv_text = new_http_text
    else:
        new_http_text = _insert_after_brace(http_text, _h_open, http_snippet)
        new_srv_text = _insert_before_brace(srv_text, s_close, srv_snippet)

    # Per-file install-dir actions, computed before any change so the
    # dry-run plan is exact: create / overwrite (backed up) / preserve.
    file_actions = {}
    for name in dist_files:
        dst = install_dir / name
        shipped = (DIST_NGINX / name).read_bytes().replace(b"\r\n", b"\n")
        if dst.is_symlink():
            # Following it would write outside the install dir (a
            # dangling link reads as "create" in the plan) and rollback
            # would orphan the created target. Refuse, like install.py.
            raise NginxInstallError(
                f"install-dir destination {dst} is a symlink to "
                f"{dst.resolve()}; refusing to write through it "
                "(remove the symlink or choose another --install-dir)")
        if dst.exists() and not dst.is_file():
            raise NginxInstallError(
                f"install-dir destination {dst} exists and is not a "
                "regular file; refusing to overwrite it")
        if not dst.exists():
            file_actions[name] = "create"
        elif dst.is_file() and dst.read_bytes().replace(b"\r\n", b"\n") == shipped:
            file_actions[name] = "overwrite (identical to shipped; backup taken)"
        elif name in PRESERVE_FILES and not force:
            file_actions[name] = ("PRESERVE existing customized file "
                                  "(differs from shipped default; pass --force to overwrite)")
        else:
            file_actions[name] = "OVERWRITE existing file (differs from shipped; backup taken)"
    plan = [
        f"{'APPLY' if apply else 'DRY RUN'}: install NaaB Gate {version} for Nginx",
        f"  install dir: {install_dir} ({len(dist_files)} file(s): {', '.join(dist_files)})",
    ]
    for name in dist_files:
        plan.append(f"    {install_dir / name}: {file_actions[name]}")
    plan += [
        f"  http {{}} include target: {nginx_conf}",
        f"  server {{}} include target: {server_path} (first server block of {len(srv_blocks)})",
        f"  options: bots={with_bots} cookie={with_cookie} hardening={with_hardening} logging={with_logging}",
        f"  reload after verify: {reload_nginx}",
    ]
    if len(srv_blocks) > 1:
        plan.append(
            f"  WARNING: {len(srv_blocks)} http-context server {{}} blocks found in "
            f"{server_path}; only the FIRST receives the NaaB Gate SERVER include "
            "and is protected. Add the include to the other server blocks "
            "manually (docs/en/nginx.md) or re-run with --server-conf per vhost.")
    if not apply:
        plan.append("  re-run with --yes to apply. Backups and automatic `nginx -t` rollback are enabled.")
        return "\n".join(plan)

    backups = {}
    created_files = []
    created_dir = not install_dir.exists()
    found_bin = find_nginx_binary(binary)
    try:
        install_dir.mkdir(parents=True, exist_ok=True)
        for name in dist_files:
            dst = install_dir / name
            if file_actions[name].startswith("PRESERVE"):
                plan.append(f"  preserved customized {dst} (not overwritten)")
                continue
            if dst.exists():
                backups[dst] = _backup(dst)
            else:
                created_files.append(dst)
            _write_atomic(dst, (DIST_NGINX / name).read_text(encoding="utf-8").replace("\r\n", "\n"), "\n")

        # Lost-update guard: refuse if either conf changed since reading.
        if _read(nginx_conf)[0] != http_text:
            raise NginxInstallError(f"{nginx_conf} changed on disk since it was read; re-run.")
        if not _same_file(server_path, nginx_conf) and _read(server_path)[0] != srv_text:
            raise NginxInstallError(f"{server_path} changed on disk since it was read; re-run.")
        backups[nginx_conf] = _backup(nginx_conf)
        if not _same_file(server_path, nginx_conf):
            backups[server_path] = _backup(server_path)
        # Write http (maps) before server (enforcement) so a crash between
        # the two never leaves includes referencing undefined variables.
        _write_atomic(nginx_conf, new_http_text, http_eol)
        if not _same_file(server_path, nginx_conf):
            _write_atomic(server_path, new_srv_text, srv_eol)

        if found_bin:
            ok, out = _run_nginx_test(found_bin, nginx_conf)
            if not ok:
                raise NginxInstallError(f"nginx -t failed; rolled back changes:\n{out}")
            plan.append("  nginx -t: PASS")
            if reload_nginx:
                rok, rout = _run_nginx_reload(found_bin, nginx_conf)
                if not rok:
                    raise NginxInstallError(f"nginx -s reload failed:\n{rout}")
                plan.append("  nginx -s reload: OK")
        else:
            plan.append("  WARNING: nginx binary not found; skipped `nginx -t` (verify manually before reload).")
    except Exception:
        # Automatic rollback of modified configs and newly created artifacts.
        for orig, bkp in backups.items():
            try:
                shutil.copy2(bkp, orig)
            except OSError:
                pass
        for path in created_files:
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
        if created_dir:
            try:
                install_dir.rmdir()
            except OSError:
                pass
        raise

    plan.append("  backups: " + ", ".join(str(b) for b in backups.values()))
    return "\n".join(plan)


def remove_nginx(nginx_conf, server_conf=None, binary=None, apply=False, reload_nginx=False):
    nginx_conf = pathlib.Path(nginx_conf)
    server_path = pathlib.Path(server_conf) if server_conf else nginx_conf

    http_text, http_eol = _read(nginx_conf)
    new_http, removed_http = _remove_slot(http_text, "HTTP")
    if _same_file(server_path, nginx_conf):
        srv_text = http_text
        new_http, removed_srv = _remove_slot(new_http, "SERVER")
        new_srv, srv_eol = new_http, http_eol
    else:
        srv_text, srv_eol = _read(server_path)
        new_srv, removed_srv = _remove_slot(srv_text, "SERVER")

    if not removed_http and not removed_srv:
        raise NginxInstallError("no NaaB Gate managed Nginx blocks found; nothing to remove")

    plan = [
        f"{'APPLY' if apply else 'DRY RUN'}: remove NaaB Gate managed Nginx blocks",
        f"  remove HTTP block from {nginx_conf}: {removed_http}",
        f"  remove SERVER block from {server_path}: {removed_srv}",
        "  (files under install dir are left untouched for safe rollback; remove manually once verified)",
    ]
    if not apply:
        plan.append("  re-run with --yes to apply.")
        return "\n".join(plan)

    backups = {}
    found_bin = find_nginx_binary(binary)
    try:
        # Lost-update guard (mirrors install): refuse if either conf
        # changed since it was read, instead of reverting the edit.
        if _read(nginx_conf)[0] != http_text:
            raise NginxInstallError(f"{nginx_conf} changed on disk since it was read; re-run.")
        if not _same_file(server_path, nginx_conf) and _read(server_path)[0] != srv_text:
            raise NginxInstallError(f"{server_path} changed on disk since it was read; re-run.")
        if removed_http or (_same_file(server_path, nginx_conf) and removed_srv):
            backups[nginx_conf] = _backup(nginx_conf)
            _write_atomic(nginx_conf, new_http, http_eol)
        if not _same_file(server_path, nginx_conf) and removed_srv:
            backups[server_path] = _backup(server_path)
            _write_atomic(server_path, new_srv, srv_eol)
        if found_bin:
            ok, out = _run_nginx_test(found_bin, nginx_conf)
            if not ok:
                raise NginxInstallError(f"nginx -t failed after removal; rolled back:\n{out}")
            plan.append("  nginx -t: PASS")
            if reload_nginx:
                rok, rout = _run_nginx_reload(found_bin, nginx_conf)
                if not rok:
                    raise NginxInstallError(f"nginx -s reload failed:\n{rout}")
                plan.append("  nginx -s reload: OK")
    except Exception:
        for orig, bkp in backups.items():
            try:
                shutil.copy2(bkp, orig)
            except OSError:
                pass
        raise
    plan.append("  backups: " + ", ".join(str(b) for b in backups.values()))
    return "\n".join(plan)


def status_nginx(nginx_conf, server_conf=None):
    nginx_conf = pathlib.Path(nginx_conf)
    server_path = pathlib.Path(server_conf) if server_conf else nginx_conf
    result = {"nginx_conf": str(nginx_conf), "server_conf": str(server_path),
              "http_installed": False, "server_installed": False,
              "version": None, "malformed": None}
    try:
        ht, _ = _read(nginx_conf)
        hb = find_managed_blocks(ht)
        for b in hb:
            if b["slot"] == "HTTP":
                result["http_installed"] = True
                result["version"] = b["version"]
            if _same_file(server_path, nginx_conf) and b["slot"] == "SERVER":
                result["server_installed"] = True
        if not _same_file(server_path, nginx_conf):
            st, _ = _read(server_path)
            for b in find_managed_blocks(st):
                if b["slot"] == "SERVER":
                    result["server_installed"] = True
                    result["version"] = result["version"] or b["version"]
    except NginxInstallError as exc:
        result["malformed"] = str(exc)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Safe NaaB Gate Nginx installer", allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)

    p_disc = sub.add_parser("discover", allow_abbrev=False, help="read-only discovery of nginx binary and config")
    p_disc.add_argument("--binary", default=None)
    p_disc.add_argument("--nginx-conf", default=None)

    p_stat = sub.add_parser("status", allow_abbrev=False, help="check installed NaaB Gate Nginx blocks")
    p_stat.add_argument("--nginx-conf", required=True)
    p_stat.add_argument("--server-conf", default=None)

    p_inst = sub.add_parser("install", allow_abbrev=False, help="plan/apply NaaB Gate Nginx includes")
    p_inst.add_argument("--nginx-conf", required=True)
    p_inst.add_argument("--server-conf", default=None)
    p_inst.add_argument("--install-dir", default="/etc/nginx/naab-gate")
    p_inst.add_argument("--with-bots", action="store_true")
    p_inst.add_argument("--with-cookie", action="store_true", help="enable optional limited cookie-payload module NG-104..106 (off by default)")
    p_inst.add_argument("--with-hardening", action="store_true")
    p_inst.add_argument("--with-logging", action="store_true")
    p_inst.add_argument("--log-path", default="/var/log/nginx/naabgate-security.jsonl")
    p_inst.add_argument("--binary", default=None)
    p_inst.add_argument("--yes", action="store_true", help="apply changes (default: dry-run)")
    p_inst.add_argument("--reload", action="store_true", help="reload nginx only after nginx -t passes")
    p_inst.add_argument("--force", action="store_true",
                        help="overwrite customized naab-gate-mode.conf / exclusions map in install dir (default: preserve)")

    p_rem = sub.add_parser("remove", allow_abbrev=False, help="remove NaaB Gate managed Nginx blocks")
    p_rem.add_argument("--nginx-conf", required=True)
    p_rem.add_argument("--server-conf", default=None)
    p_rem.add_argument("--binary", default=None)
    p_rem.add_argument("--yes", action="store_true", help="apply changes (default: dry-run)")
    p_rem.add_argument("--reload", action="store_true")

    p_ver = sub.add_parser("verify", allow_abbrev=False, help="run `nginx -t` against the target config")
    p_ver.add_argument("--nginx-conf", required=True)
    p_ver.add_argument("--binary", default=None)

    args = parser.parse_args(argv)
    try:
        if args.command == "discover":
            print(json.dumps(discover(args.binary, args.nginx_conf), indent=2))
            return 0
        if args.command == "status":
            st = status_nginx(args.nginx_conf, args.server_conf)
            print(json.dumps(st, indent=2))
            return 0 if not st["malformed"] else 1
        if args.command == "install":
            print(install_nginx(
                args.nginx_conf, server_conf=args.server_conf,
                install_dir=args.install_dir, with_bots=args.with_bots, with_cookie=args.with_cookie,
                with_hardening=args.with_hardening, with_logging=args.with_logging,
                log_path=args.log_path, binary=args.binary,
                apply=args.yes, reload_nginx=args.reload, force=args.force))
            return 0
        if args.command == "remove":
            print(remove_nginx(
                args.nginx_conf, server_conf=args.server_conf,
                binary=args.binary, apply=args.yes, reload_nginx=args.reload))
            return 0
        binary = find_nginx_binary(args.binary)
        if not binary:
            raise NginxInstallError("nginx binary not found; pass --binary")
        ok, out = _run_nginx_test(binary, args.nginx_conf)
        print(out)
        return 0 if ok else 1
    except NginxInstallError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
