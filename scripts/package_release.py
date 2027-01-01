#!/usr/bin/env python3
"""Build the reproducible NaaB Gate installation archive and release manifest.

Creates:
  - naab-gate-<version>-apache.zip (contains Apache + Nginx dist, installers,
    exclusions config, license/notices, and full EN/FA docs)
  - SHA256SUMS (LF-clean SHA-256 checksum for the archive)
  - MANIFEST.json (build metadata: version, commit SHA, Python, platform,
    zero-runtime-dependency SBOM-lite summary, SHA-256 checksum)

The zip itself is byte-reproducible across OSes (fixed timestamps, LF line
endings, fixed Unix creator system, symlink refusal).

Usage:
  python scripts/package_release.py [--output-dir DIR]        # build archive
  python scripts/package_release.py --verify [--output-dir DIR]
      # verify the EXISTING archive+MANIFEST+SHA256SUMS in DIR (writes
      # nothing): hashes, version, exact member set, per-file hashes,
      # then extraction + installer smoke test. A stale/corrupt/tampered
      # artifact fails instead of being silently rebuilt over.
  python scripts/package_release.py --build-and-verify [--output-dir DIR]
      # build, then verify what was just built (CI on a fresh checkout)
"""
import argparse
import hashlib
import json
import pathlib
import os
import platform
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

PACKAGE_FILES = [
    "dist/apache/.htaccess",
    "dist/apache/bots.htaccess.optional",
    "dist/apache/cookie.htaccess.optional",
    "dist/apache/hardening.htaccess.optional",
    "dist/apache/naab-gate-logging.conf",
    "dist/apache/wordpress.htaccess.optional",
    "dist/nginx/naab-gate-mode.conf",
    "dist/nginx/naab-gate-maps.conf",
    "dist/nginx/naab-gate-exclusions-maps.conf",
    "dist/nginx/naab-gate-server.conf",
    "dist/nginx/naab-gate-bots-maps.conf",
    "dist/nginx/naab-gate-bots-server.conf",
    "dist/nginx/naab-gate-cookie-maps.conf",
    "dist/nginx/naab-gate-cookie-server.conf",
    "dist/nginx/naab-gate-hardening.conf",
    "dist/nginx/naab-gate-logging.conf",
    "config/nginx/exclusions.json",
    "scripts/install.py",
    "scripts/install_nginx.py",
    "scripts/nginx_exclusions.py",
    # The Nginx installer and exclusions compiler read the registry
    # version/rules from rules/registry/rules.json, and the documented
    # exclusions workflow re-runs scripts/build.py: without these (and
    # the companion rule sources build.py copies into dist/) the
    # archive's own documented commands fail on first use.
    "scripts/build.py",
    "rules/registry/rules.json",
    "rules/apache/hardening.htaccess",
    "rules/apache/logging.conf",
    "rules/nginx/hardening.conf",
    "rules/nginx/logging.conf",
    "rules/profiles/wordpress.htaccess",
    "README.md",
    # Brand logos referenced by the README header; without them the
    # archive README renders with broken images.
    "assets/brand/naab-gate-logo-light.svg",
    "assets/brand/naab-gate-logo-dark.svg",
    "CHANGELOG.md",
    "LICENSE",
    "NOTICE",
    "docs/en/installation.md",
    "docs/en/configuration.md",
    "docs/en/limitations.md",
    "docs/en/troubleshooting.md",
    "docs/en/updating-and-removal.md",
    "docs/en/rule-reference.md",
    "docs/en/hardening-and-headers.md",
    "docs/en/wordpress.md",
    "docs/en/logging.md",
    "docs/en/modes-and-logging.md",
    "docs/en/advanced-protection.md",
    "docs/en/compatibility.md",
    "docs/en/release-process.md",
    "docs/en/performance.md",
    "docs/en/advanced.md",
    "docs/en/simple-guide.md",
    "docs/en/nginx.md",
    "docs/fa/README.md",
    "docs/fa/installation.md",
    "docs/fa/configuration.md",
    "docs/fa/limitations.md",
    "docs/fa/troubleshooting.md",
    "docs/fa/rule-reference.md",
    "docs/fa/hardening.md",
    "docs/fa/wordpress.md",
    "docs/fa/logging.md",
    "docs/fa/modes-and-logging.md",
    "docs/fa/advanced-protection.md",
    "docs/fa/performance.md",
    "docs/fa/updating-and-removal.md",
    "docs/fa/compatibility.md",
    "docs/fa/simple-guide.md",
    "docs/fa/nginx.md",
    # Linked from README/packaged docs; without these the archive contains
    # dead relative links.
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/architecture/architecture-decision-record.md",
    "docs/architecture/modes-logging-exclusions.md",
    "docs/architecture/nginx-edition.md",
    "docs/research/competitive-analysis.md",
    "docs/research/documentation-parity.md",
    "docs/research/false-positive-validation.md",
    "docs/research/litespeed-compatibility.md",
    "docs/research/wordpress-woocommerce-compatibility.md",
    "docs/roadmap/DEVELOPMENT-STATUS.md",
    "docs/roadmap/PROJECT-ROADMAP.md",
]


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def version():
    data = json.loads((ROOT / "rules" / "registry" / "rules.json").read_text(encoding="utf-8"),
                      object_pairs_hook=_reject_duplicate_keys)
    return data["registry_version"]


def archive_name():
    return f"naab-gate-{version()}-apache.zip"


def _git_sha():
    try:
        top = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"], cwd=str(ROOT),
            text=True, stderr=subprocess.DEVNULL).strip()
        if pathlib.Path(top).resolve() != ROOT.resolve():
            return "unknown"  # ROOT is inside some other repository
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=str(ROOT), text=True, stderr=subprocess.DEVNULL).strip()
        if dirty:
            return "unknown (dirty tree)"  # bytes may not match HEAD
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return "unknown"


def has_symlink_component(rel):
    """True if any component of ROOT/rel (relative to ROOT) is a symlink."""
    cur = ROOT
    for part in pathlib.PurePosixPath(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def build(output_dir):
    output_dir = pathlib.Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    prefix = f"naab-gate-{version()}-apache"
    missing = [f for f in PACKAGE_FILES if not (ROOT / f).exists()]
    if missing:
        raise SystemExit(f"package sources missing: {missing}")
    symlinked = [f for f in PACKAGE_FILES if has_symlink_component(f)]
    if symlinked:
        raise SystemExit(f"package sources must not be symlinks (refusing to archive through them): {symlinked}")
    # Capture HEAD before writing tracked outputs into output_dir (otherwise
    # replacing the tracked archive dirties the tree before MANIFEST is built).
    source_commit = _git_sha()
    zip_path = output_dir / archive_name()
    file_hashes = {}
    # mkstemp (O_EXCL, unpredictable name): a pre-planted symlink at a
    # fixed "<archive>.tmp" path must not redirect the build.
    fd, tmp_name = tempfile.mkstemp(prefix=".naabgate-pkg-", suffix=".tmp",
                                    dir=str(output_dir))
    tmp_zip = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            with zipfile.ZipFile(fh, "w", compression=zipfile.ZIP_DEFLATED,
                                 compresslevel=9) as zf:
                for rel in PACKAGE_FILES:
                    info = zipfile.ZipInfo(f"{prefix}/{rel}",
                                           date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    payload = (ROOT / rel).read_bytes().replace(b"\r\n", b"\n")
                    file_hashes[rel] = hashlib.sha256(payload).hexdigest()
                    zf.writestr(info, payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_zip, 0o644)
        os.replace(tmp_zip, zip_path)  # atomic: never leave a half-written archive
    except BaseException:
        try:
            tmp_zip.unlink()
        except OSError:
            pass
        raise
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sums_path = output_dir / "SHA256SUMS"
    sums_path.write_text(f"{digest}  {archive_name()}\n", encoding="utf-8", newline="\n")

    manifest = {
        "product": "NaaB Gate",
        "version": version(),
        "archive": archive_name(),
        "archive_size_bytes": zip_path.stat().st_size,
        "archive_sha256": digest,
        "source_commit": source_commit,
        "builder_python": platform.python_version(),
        "builder_platform": platform.platform(),
        "file_count": len(PACKAGE_FILES),
        "files": file_hashes,
        "runtime_dependencies": [],
        "sbom_note": "Zero third-party Python/PHP/DB runtime dependencies. Requires Apache 2.4 (mod_rewrite) or Nginx.",
    }
    manifest_path = output_dir / "MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return zip_path, sums_path, digest


class PackageError(Exception):
    pass


def _expected_members():
    prefix = f"naab-gate-{version()}-apache"
    return {f"{prefix}/{rel}" for rel in PACKAGE_FILES}


def verify(zip_path):
    """Validate archive member set, extract, and smoke-test both installers."""
    zip_path = pathlib.Path(zip_path)
    if not zip_path.exists():
        raise PackageError(f"archive does not exist: {zip_path}")
    with tempfile.TemporaryDirectory(prefix="naabpkg-") as td:
        work = pathlib.Path(td)
        try:
            zf_ctx = zipfile.ZipFile(zip_path)
        except (zipfile.BadZipFile, OSError) as exc:
            raise PackageError(f"archive is not a readable zip: {exc}") from exc
        with zf_ctx as zf:
            members = zf.namelist()
            for info in zf.infolist():
                name = info.filename
                if name.startswith(("/", "\\")) or ".." in pathlib.PurePosixPath(name).parts:
                    raise PackageError(f"unsafe archive member path: {name!r}")
                # A member stored as a symlink (or device/fifo) extracts
                # as one under unzip even though Python extractall masks
                # it as a regular file: reject anything that is not a
                # plain 0644 regular file with the fixed timestamp.
                mode = info.external_attr >> 16
                if mode not in (0o100644, 0o644):
                    raise PackageError(
                        f"archive member {name!r} has non-regular mode {mode:o} "
                        "(symlink/device members are refused)")
                if info.create_system != 3 or info.date_time != (1980, 1, 1, 0, 0, 0):
                    raise PackageError(
                        f"archive member {name!r} lacks the reproducible "
                        "creator/timestamp metadata")
            if set(members) != _expected_members() or len(members) != len(set(members)):
                extra = sorted(set(members) - _expected_members())
                missing = sorted(_expected_members() - set(members))
                raise PackageError(
                    f"archive member set mismatch (extra={extra}, missing={missing})")
            zf.extractall(work)
        roots = [p for p in work.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise PackageError(f"expected exactly one top-level dir in archive, got {roots}")
        root = roots[0]
        for rel in PACKAGE_FILES:
            if not (root / rel).exists():
                raise PackageError(f"missing in archive: {rel}")
        installer = root / "scripts" / "install.py"
        target = work / "sample.htaccess"
        original = b"# BEGIN WordPress\r\nRewriteEngine On\r\n# END WordPress\r\n"
        target.write_bytes(original)

        def run(script, *args):
            proc = subprocess.run([sys.executable, str(script), *args],
                                  capture_output=True, text=True, encoding="utf-8")
            if proc.returncode != 0:
                raise PackageError(f"{script.name} {args} failed: {proc.stdout} {proc.stderr}")
            return proc.stdout

        run(installer, "install", "--target", str(target), "--yes")
        out = run(installer, "status", "--target", str(target))
        if "installed: True" not in out:
            raise PackageError(f"installer status after install unexpected: {out}")
        run(installer, "remove", "--target", str(target), "--yes")
        if target.read_bytes() != original:
            raise PackageError("installer round-trip not byte-exact")
        # Nginx installer smoke: a real install+remove round-trip from
        # the extracted archive (status alone never reads the registry
        # and masked a missing-registry archive), plus the exclusions
        # compiler and build check the docs tell archive users to run.
        sample_conf = work / "nginx.conf"
        # Use writable temp paths and an unprivileged loopback port so real
        # `nginx -t` on Linux validates the generated config as non-root.
        import socket as _socket
        with _socket.socket() as _s:
            _s.bind(("127.0.0.1", 0))
            _port = _s.getsockname()[1]
        sample_text = (
            f'pid "{(work / "nginx.pid").as_posix()}";\n'
            f'error_log "{(work / "error.log").as_posix()}";\n'
            "events {}\n"
            "http {\n"
            f'    access_log "{(work / "access.log").as_posix()}";\n'
            "    server {\n"
            f"        listen 127.0.0.1:{_port};\n"
            "        server_name example.com;\n"
            "    }\n"
            "}\n"
        )
        sample_conf.write_text(sample_text, encoding="utf-8")
        out = run(root / "scripts" / "install_nginx.py", "status",
                  "--nginx-conf", str(sample_conf))
        if '"http_installed": false' not in out:
            raise PackageError(f"nginx installer status unexpected: {out}")
        run(root / "scripts" / "install_nginx.py", "install",
            "--nginx-conf", str(sample_conf),
            "--install-dir", str(work / "naab-gate"), "--yes")
        out = run(root / "scripts" / "install_nginx.py", "status",
                  "--nginx-conf", str(sample_conf))
        if '"http_installed": true' not in out:
            raise PackageError(f"nginx installer status after install unexpected: {out}")
        run(root / "scripts" / "install_nginx.py", "remove",
            "--nginx-conf", str(sample_conf), "--yes")
        if sample_conf.read_text(encoding="utf-8") != sample_text:
            raise PackageError("nginx installer round-trip not byte-exact")
        run(root / "scripts" / "nginx_exclusions.py", "--check")
        run(root / "scripts" / "build.py", "--check")
    print("package verify: member set + extraction + Apache/Nginx installer smoke PASS")


def verify_existing(output_dir):
    """Verify pre-existing archive + MANIFEST.json + SHA256SUMS. Writes nothing."""
    output_dir = pathlib.Path(output_dir)
    manifest_path = output_dir / "MANIFEST.json"
    sums_path = output_dir / "SHA256SUMS"
    zip_path = output_dir / archive_name()
    for path in (manifest_path, sums_path, zip_path):
        if not path.exists():
            raise PackageError(
                f"missing {path}; --verify checks existing artifacts and writes "
                "nothing (use --build-and-verify to build first)")
    stale = sorted(p.name for p in output_dir.glob("naab-gate-*.zip")
                   if p.name != archive_name())
    if stale:
        raise PackageError(f"stale archive(s) in {output_dir}: {stale} (remove or archive them)")
    # Anything else in the release dir (notes, stray downloads, temp
    # files) would be published alongside the verified artifacts or mask
    # which files were actually verified: flag it.
    extra_files = sorted(p.name for p in output_dir.iterdir()
                         if p.name not in {archive_name(), "MANIFEST.json", "SHA256SUMS"})
    if extra_files:
        raise PackageError(
            f"unexpected file(s) in {output_dir}: {extra_files} "
            "(release dir must contain only the archive, MANIFEST.json, SHA256SUMS)")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"),
                              object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, UnicodeDecodeError, OSError) as exc:
        raise PackageError(f"MANIFEST.json is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise PackageError(
            f"MANIFEST.json must be a JSON object, got {type(manifest).__name__}")
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    checks = [
        ("manifest version", manifest.get("version"), version()),
        ("manifest archive", manifest.get("archive"), archive_name()),
        ("manifest archive_sha256", manifest.get("archive_sha256"), digest),
        ("manifest archive_size_bytes", manifest.get("archive_size_bytes"),
         zip_path.stat().st_size),
        ("manifest file_count", manifest.get("file_count"), len(PACKAGE_FILES)),
    ]
    for label, got, want in checks:
        if got != want:
            raise PackageError(f"{label} mismatch: {got!r} != {want!r}")
    # Provenance fields: shape-check them so a forged manifest cannot
    # claim a different product/commit/dependency set under a valid hash.
    import re as _re
    if manifest.get("product") != "NaaB Gate":
        raise PackageError(f"manifest product mismatch: {manifest.get('product')!r}")
    commit = manifest.get("source_commit")
    if commit not in ("unknown", "unknown (dirty tree)") and not (
            isinstance(commit, str) and _re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise PackageError(f"manifest source_commit malformed: {commit!r}")
    if manifest.get("runtime_dependencies") != []:
        raise PackageError(
            f"manifest runtime_dependencies must be []: "
            f"{manifest.get('runtime_dependencies')!r}")
    for field in ("builder_python", "builder_platform", "sbom_note"):
        if not isinstance(manifest.get(field), str) or not manifest[field]:
            raise PackageError(f"manifest {field} must be a non-empty string")
    try:
        sums = sums_path.read_text(encoding="utf-8").strip()
    except (UnicodeDecodeError, OSError) as exc:
        raise PackageError(f"SHA256SUMS is not readable UTF-8: {exc}") from exc
    if sums != f"{digest}  {archive_name()}":
        raise PackageError(f"SHA256SUMS mismatch: {sums!r} != '{digest}  {archive_name()}'")
    file_hashes = manifest.get("files")
    if not isinstance(file_hashes, dict) or not file_hashes:
        raise PackageError("MANIFEST.json must contain a non-empty 'files' hash map")
    if set(file_hashes) != set(PACKAGE_FILES):
        raise PackageError("manifest per-file hash set does not match PACKAGE_FILES")
    prefix = f"naab-gate-{version()}-apache"
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for rel, want in file_hashes.items():
                got = hashlib.sha256(zf.read(f"{prefix}/{rel}")).hexdigest()
                if got != want:
                    raise PackageError(f"per-file hash mismatch for {rel}")
    except (zipfile.BadZipFile, KeyError, OSError) as exc:
        raise PackageError(f"archive is not a readable zip: {exc}") from exc
    # Stale-vs-source: when run inside the source tree, the archive must
    # match the files currently on disk. An archive built before a source
    # edit verifies against its own manifest but is stale; fail here.
    if (ROOT / "rules" / "registry" / "rules.json").exists():
        stale_vs_source = []
        for rel in PACKAGE_FILES:
            src = ROOT / rel
            if not src.exists():
                stale_vs_source.append(f"{rel} (missing on disk)")
                continue
            payload = src.read_bytes().replace(b"\r\n", b"\n")
            if hashlib.sha256(payload).hexdigest() != file_hashes[rel]:
                stale_vs_source.append(rel)
        if stale_vs_source:
            raise PackageError(
                "archive is stale vs source tree (rebuild with "
                f"--build-and-verify): {stale_vs_source}")
    verify(zip_path)
    print(f"package verify-existing: {archive_name()} sha256 {digest} PASS")
    return zip_path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build/verify NaaB Gate release archive and manifest",
        allow_abbrev=False)
    parser.add_argument("--output-dir", default=str(ROOT / "dist-release"))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--verify", action="store_true",
                       help="verify EXISTING archive+MANIFEST+SHA256SUMS (writes nothing)")
    group.add_argument("--build-and-verify", action="store_true",
                       help="build the archive, then verify it")
    args = parser.parse_args(argv)
    try:
        if args.verify:
            verify_existing(args.output_dir)
            return 0
        zip_path, sums_path, digest = build(args.output_dir)
        print(f"built {zip_path} ({zip_path.stat().st_size} bytes)")
        print(f"sha256 {digest} -> {sums_path}")
        if args.build_and_verify:
            verify_existing(args.output_dir)
        return 0
    except PackageError as exc:
        print(f"package verify FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
