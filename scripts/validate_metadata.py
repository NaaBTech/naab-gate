#!/usr/bin/env python3
"""Validate version, documentation, and release metadata consistency.

Single source of truth: rules/registry/rules.json (`registry_version`).
Works cleanly on normal development branches (does NOT require a release tag).
Pass --tag vX.Y.Z for strict release/tag gating.

Checks:
  1. registry_version is valid semver.
  2. Generated Apache/Nginx marker headers match registry_version.
  3. CHANGELOG.md has an entry matching registry_version and an [Unreleased] heading.
  4. docs/en/rule-reference.md matches every rule in the registry (no drift).
  5. scripts/package_release.py PACKAGE_FILES contains every dist/ artifact and EN/FA guide.
  6. No unexpected Persian/Arabic-Indic digits in repository docs (English ASCII digits policy).
  7. When --tag is given: verifies tag matches v<registry_version>.

Usage:
  python scripts/validate_metadata.py [--tag v1.1.1]
"""
import argparse
import json
import pathlib
import re
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import package_release as pkg_mod  # noqa: E402

ROOT = SCRIPT_DIR.parent
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
CHANGELOG = ROOT / "CHANGELOG.md"
RULE_REF = ROOT / "docs" / "en" / "rule-reference.md"

SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                       r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?"
                       r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
NON_ASCII_DIGITS_RE = re.compile(r"[\u06f0-\u06f9\u0660-\u0669\u066b]")


def validate(tag=None):
    errors = []
    reg = json.loads(REGISTRY.read_text(encoding="utf-8"))
    version = str(reg.get("registry_version", ""))
    if not SEMVER_RE.fullmatch(version):
        errors.append(f"invalid registry_version: {version!r}")

    # 1. Generated dist marker versions match registry_version.
    for rel in (
        "dist/apache/.htaccess",
        "dist/apache/bots.htaccess.optional",
        "dist/nginx/naab-gate-mode.conf",
        "dist/nginx/naab-gate-maps.conf",
        "dist/nginx/naab-gate-exclusions-maps.conf",
        "dist/nginx/naab-gate-server.conf",
        "dist/nginx/naab-gate-bots-maps.conf",
        "dist/nginx/naab-gate-bots-server.conf",
    ):
        p = ROOT / rel
        if not p.exists():
            errors.append(f"missing generated file: {rel}")
            continue
        lines = p.read_text(encoding="utf-8").splitlines()
        first_line = lines[0] if lines else ""
        if f"BEGIN NAAB GATE {version} " not in first_line:
            errors.append(f"{rel}: marker version mismatch (line 1: {first_line!r}, expected {version})")
    # Companion artifacts carry kind markers (no version); verify presence so
    # a truncated/wrong companion cannot ship unnoticed.
    for rel, marker in (
        ("dist/apache/hardening.htaccess.optional", "# BEGIN NAAB GATE HARDENING"),
        ("dist/apache/naab-gate-logging.conf", "# BEGIN NAAB GATE LOGGING"),
        ("dist/apache/wordpress.htaccess.optional", "# BEGIN NAAB GATE WORDPRESS PROFILE"),
        ("dist/nginx/naab-gate-hardening.conf", "# BEGIN NAAB GATE HARDENING"),
        ("dist/nginx/naab-gate-logging.conf", "# BEGIN NAAB GATE LOGGING"),
    ):
        p = ROOT / rel
        if not p.exists():
            errors.append(f"missing generated file: {rel}")
            continue
        lines = p.read_text(encoding="utf-8").splitlines()
        if not lines or not lines[0].startswith(marker):
            errors.append(f"{rel}: companion marker mismatch (line 1: {lines[0] if lines else ''!r})")

    # 2. CHANGELOG.md headings.
    changelog = CHANGELOG.read_text(encoding="utf-8")
    headings = [ln.strip() for ln in changelog.splitlines() if ln.startswith("## [")]
    if not any(h.startswith("## [Unreleased]") for h in headings):
        errors.append("CHANGELOG.md missing '## [Unreleased]' heading")
    if not any(h.startswith(f"## [{version}]") for h in headings):
        errors.append(f"CHANGELOG.md missing heading for registry_version '## [{version}]'")

    # 3. Rule reference table matches registry exactly.
    rule_ref = RULE_REF.read_text(encoding="utf-8")
    for r in reg["rules"]:
        expected = f"| {r['id']} | {r['name']} | {r['target']} | {r['severity']}/{r['confidence']} |"
        if expected not in rule_ref:
            errors.append(f"docs/en/rule-reference.md out of sync for {r['id']}: missing {expected!r}")
    table_ids = set(re.findall(r"^\| (NG-\d+) \|", rule_ref, re.MULTILINE))
    registry_ids = {r["id"] for r in reg["rules"]}
    # Bots are documented in prose/table too; stale rows must not survive.
    if table_ids - registry_ids:
        errors.append(f"docs/en/rule-reference.md has stale rule rows: {sorted(table_ids - registry_ids)}")
    fa_ref_path = ROOT / "docs" / "fa" / "rule-reference.md"
    if fa_ref_path.exists():
        fa_ref = fa_ref_path.read_text(encoding="utf-8")
        for rid in sorted(registry_ids):
            if rid not in fa_ref:
                errors.append(f"docs/fa/rule-reference.md missing rule {rid}")

    # 4. Package completeness vs dist/ and docs/en, docs/fa.
    pkg_set = set(pkg_mod.PACKAGE_FILES)
    if len(pkg_set) != len(pkg_mod.PACKAGE_FILES):
        errors.append("scripts/package_release.py PACKAGE_FILES contains duplicates")
    for folder in ("dist/apache", "dist/nginx", "docs/en", "docs/fa",
                   "docs/architecture", "docs/research", "docs/roadmap"):
        for f in sorted((ROOT / folder).rglob("*")):
            if f.is_file():
                rel = f.relative_to(ROOT).as_posix()
                if rel not in pkg_set:
                    errors.append(f"PACKAGE_FILES missing {rel}")
    for rel in pkg_mod.PACKAGE_FILES:
        if not (ROOT / rel).exists():
            errors.append(f"PACKAGE_FILES entry does not exist: {rel}")
    # dist-release manifest/sums, when present, must agree with the registry
    # (the zip itself is gitignored and may legitimately be absent).
    manifest_path = ROOT / "dist-release" / "MANIFEST.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError:
            manifest = {}
            errors.append("dist-release/MANIFEST.json is not valid JSON")
        if manifest.get("version") != version:
            errors.append(
                f"dist-release/MANIFEST.json version {manifest.get('version')!r} != registry {version!r}")
        if manifest.get("archive") != pkg_mod.archive_name():
            errors.append(
                f"dist-release/MANIFEST.json archive {manifest.get('archive')!r} != {pkg_mod.archive_name()!r}")
    # Documented installer CLI flags must exist (docs once shipped --conf /
    # --bots, which argparse rejects verbatim).
    known_flags = {
        "install_nginx.py": {"--nginx-conf", "--server-conf", "--install-dir", "--with-bots",
                             "--with-hardening", "--with-logging", "--log-path", "--binary",
                             "--yes", "--reload", "--force", "--help"},
        "install.py": {"--target", "--yes", "--help"},
    }
    for doc in sorted((ROOT / "docs").rglob("*.md")) + [ROOT / "README.md"]:
        for line in doc.read_text(encoding="utf-8").splitlines():
            # Attribute each --flag to the nearest preceding installer mention
            # on the line ("install.py" must not match inside install_nginx.py).
            mentions = [(m.start(), m.group(1)) for m in
                        re.finditer(r"(?<![\w])(install_nginx\.py|install\.py)", line)]
            if not mentions:
                continue
            for fm in re.finditer(r"--[a-z][a-z-]*", line):
                prior = [name for pos, name in mentions if pos < fm.start()]
                if not prior:
                    continue
                script = prior[-1]
                if fm.group(0) not in known_flags[script]:
                    errors.append(
                        f"{doc.relative_to(ROOT).as_posix()}: documented flag {fm.group(0)} "
                        f"does not exist for {script}: {line.strip()[:100]!r}")

    # 5. Enforce ASCII English digits across docs/.
    for md in sorted((ROOT / "docs").rglob("*.md")):
        txt = md.read_text(encoding="utf-8")
        if NON_ASCII_DIGITS_RE.search(txt):
            errors.append(f"{md.relative_to(ROOT).as_posix()}: contains Persian/Arabic-Indic digits")

    # 6. Optional tag consistency check (release gating only).
    if tag is not None:
        expected_tag = f"v{version}"
        if tag != expected_tag:
            errors.append(f"release tag {tag!r} does not match registry_version {expected_tag!r}")

    return version, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate NaaB Gate metadata consistency", allow_abbrev=False)
    parser.add_argument("--tag", default=None, help="optional release tag to cross-check (e.g. v1.1.1)")
    args = parser.parse_args(argv)

    version, errors = validate(tag=args.tag)
    if errors:
        print("METADATA VALIDATION FAILED:", file=sys.stderr)
        for e in errors:
            print(" -", e, file=sys.stderr)
        return 1
    extra = f" (tag={args.tag})" if args.tag else ""
    print(f"OK: metadata consistent for registry_version={version}{extra}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
