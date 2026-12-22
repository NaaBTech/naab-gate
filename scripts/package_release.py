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
  python scripts/package_release.py [--output-dir DIR]
  python scripts/package_release.py --verify   # build + extract + installer smoke test
"""
import argparse
import hashlib
import json
import pathlib
import platform
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

PACKAGE_FILES = [
    "dist/apache/.htaccess",
    "dist/apache/bots.htaccess.optional",
    "dist/apache/hardening.htaccess.optional",
    "dist/apache/naab-gate-logging.conf",
    "dist/apache/wordpress.htaccess.optional",
    "dist/nginx/naab-gate-mode.conf",
    "dist/nginx/naab-gate-maps.conf",
    "dist/nginx/naab-gate-exclusions-maps.conf",
    "dist/nginx/naab-gate-server.conf",
    "dist/nginx/naab-gate-bots-maps.conf",
    "dist/nginx/naab-gate-bots-server.conf",
    "dist/nginx/naab-gate-hardening.conf",
    "dist/nginx/naab-gate-logging.conf",
    "config/nginx/exclusions.json",
    "scripts/install.py",
    "scripts/install_nginx.py",
    "scripts/nginx_exclusions.py",
    "README.md",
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
]


def version():
    data = json.loads((ROOT / "rules" / "registry" / "rules.json").read_text(encoding="utf-8"))
    return data["registry_version"]


def archive_name():
    return f"naab-gate-{version()}-apache.zip"


def _git_sha():
    try:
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
    zip_path = output_dir / archive_name()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in PACKAGE_FILES:
            info = zipfile.ZipInfo(f"{prefix}/{rel}", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            zf.writestr(info, (ROOT / rel).read_bytes().replace(b"\r\n", b"\n"))
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sums_path = output_dir / "SHA256SUMS"
    sums_path.write_text(f"{digest}  {archive_name()}\n", encoding="utf-8", newline="\n")

    manifest = {
        "product": "NaaB Gate",
        "version": version(),
        "archive": archive_name(),
        "archive_size_bytes": zip_path.stat().st_size,
        "archive_sha256": digest,
        "source_commit": _git_sha(),
        "builder_python": platform.python_version(),
        "builder_platform": platform.platform(),
        "file_count": len(PACKAGE_FILES),
        "runtime_dependencies": [],
        "sbom_note": "Zero third-party Python/PHP/DB runtime dependencies. Requires Apache 2.4 (mod_rewrite) or Nginx.",
    }
    manifest_path = output_dir / "MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return zip_path, sums_path, digest


def verify(zip_path):
    """Extract the archive to a temp dir and smoke-test its installer."""
    with tempfile.TemporaryDirectory(prefix="naabpkg-") as td:
        work = pathlib.Path(td)
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(work)
        roots = [p for p in work.iterdir() if p.is_dir()]
        assert len(roots) == 1, roots
        root = roots[0]
        for rel in PACKAGE_FILES:
            assert (root / rel).exists(), f"missing in archive: {rel}"
        installer = root / "scripts" / "install.py"
        assert (root / "dist" / "apache" / ".htaccess").exists()
        target = work / "sample.htaccess"
        original = b"# BEGIN WordPress\r\nRewriteEngine On\r\n# END WordPress\r\n"
        target.write_bytes(original)

        def run(*args):
            p = subprocess.run([sys.executable, str(installer), *args],
                               capture_output=True, text=True, encoding="utf-8")
            assert p.returncode == 0, (args, p.stdout, p.stderr)
            return p.stdout

        run("install", "--target", str(target), "--yes")
        out = run("status", "--target", str(target))
        assert "installed: True" in out, out
        run("remove", "--target", str(target), "--yes")
        assert target.read_bytes() == original, "round-trip not byte-exact"
    print("package verify: extraction + installer install/status/remove round-trip PASS")


def main():
    parser = argparse.ArgumentParser(description="Build NaaB Gate release archive and manifest")
    parser.add_argument("--output-dir", default=str(ROOT / "dist-release"))
    parser.add_argument("--verify", action="store_true",
                        help="also extract the archive and smoke-test its installer")
    args = parser.parse_args()
    zip_path, sums_path, digest = build(args.output_dir)
    print(f"built {zip_path} ({zip_path.stat().st_size} bytes)")
    print(f"sha256 {digest} -> {sums_path}")
    if args.verify:
        verify(zip_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
