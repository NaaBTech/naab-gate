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
  8. Org consistency: README brand header/footer, .editorconfig present,
     .gitignore does not ignore tracked dist-release/eval-reports or all zips.

Usage:
  python scripts/validate_metadata.py [--tag v1.1.2]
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


def _load_json(path):
    def reject(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"{path}: duplicate JSON key {key!r}")
            obj[key] = value
        return obj
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=reject)


def validate(tag=None):
    errors = []
    reg = _load_json(REGISTRY)
    version = str(reg.get("registry_version", ""))
    if not SEMVER_RE.fullmatch(version):
        errors.append(f"invalid registry_version: {version!r}")

    # 1. Generated dist marker versions match registry_version.
    for rel in (
        "dist/apache/.htaccess",
        "dist/apache/bots.htaccess.optional",
        "dist/apache/cookie.htaccess.optional",
        "dist/nginx/naab-gate-mode.conf",
        "dist/nginx/naab-gate-maps.conf",
        "dist/nginx/naab-gate-exclusions-maps.conf",
        "dist/nginx/naab-gate-server.conf",
        "dist/nginx/naab-gate-bots-maps.conf",
        "dist/nginx/naab-gate-bots-server.conf",
        "dist/nginx/naab-gate-cookie-maps.conf",
        "dist/nginx/naab-gate-cookie-server.conf",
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
    # (tracked release artifacts; the zip may be absent on a fresh clone
    # only if it was never committed).
    manifest_path = ROOT / "dist-release" / "MANIFEST.json"
    if manifest_path.exists():
        try:
            manifest = _load_json(manifest_path)
        except ValueError:
            manifest = {}
            errors.append("dist-release/MANIFEST.json is not valid JSON")
        if manifest.get("version") != version:
            errors.append(
                f"dist-release/MANIFEST.json version {manifest.get('version')!r} != registry {version!r}")
        if manifest.get("archive") != pkg_mod.archive_name():
            errors.append(
                f"dist-release/MANIFEST.json archive {manifest.get('archive')!r} != {pkg_mod.archive_name()!r}")
    # Documented CLI flags must exist (docs once shipped --conf /
    # --bots, which argparse rejects verbatim). Flags are derived from
    # each script's own add_argument calls so this list cannot drift.
    known_flags = {}
    for script_path in sorted((ROOT / "scripts").glob("*.py")):
        src = script_path.read_text(encoding="utf-8")
        flags = set(re.findall(r'add_argument\(\s*["\'](--[a-z][a-z-]*)["\']', src))
        flags.add("--help")
        known_flags[script_path.name] = flags
    script_alt = "|".join(re.escape(name) for name in sorted(known_flags))
    # Subcommands that are read-only must not be documented with
    # apply-only flags (status/verify once implied --yes).
    readonly = {
        "install_nginx.py": {"discover", "status", "verify"},
        "install.py": {"status"},
    }
    apply_flags = {"--yes", "--reload", "--force", "--install-dir",
                   "--with-bots", "--with-hardening", "--with-logging"}
    docs_to_scan = sorted((ROOT / "docs").rglob("*.md")) + [
        ROOT / "README.md", ROOT / "AGENTS.md", ROOT / "CHANGELOG.md"]
    for doc in docs_to_scan:
        if not doc.exists():
            continue
        for line in doc.read_text(encoding="utf-8").splitlines():
            mentions = [(m.start(), m.group(1)) for m in
                        re.finditer(rf"(?<![\w])({script_alt})", line)]
            if not mentions:
                continue
            for fm in re.finditer(r"--[a-z][a-z-]*", line):
                prior = [(pos, name) for pos, name in mentions if pos < fm.start()]
                if not prior:
                    continue
                pos, script = prior[-1]
                if "`" in line[pos:fm.start()]:
                    # Flag is in a later code span than the script mention
                    # (e.g. "`package_release.py --verify`; exclusions
                    # `--check`"): not attributable to that script.
                    continue
                if fm.group(0) not in known_flags[script]:
                    errors.append(
                        f"{doc.relative_to(ROOT).as_posix()}: documented flag {fm.group(0)} "
                        f"does not exist for {script}: {line.strip()[:100]!r}")
                between = line[pos:fm.start()]
                sub = re.search(r"\.py\s+(\w+)", between)
                if sub and sub.group(1) in readonly.get(script, set()) \
                        and fm.group(0) in apply_flags:
                    errors.append(
                        f"{doc.relative_to(ROOT).as_posix()}: {script} {sub.group(1)} "
                        f"is read-only and does not accept {fm.group(0)}: "
                        f"{line.strip()[:100]!r}")

    # 5. Enforce ASCII English digits across docs/.
    for md in sorted((ROOT / "docs").rglob("*.md")):
        txt = md.read_text(encoding="utf-8")
        if NON_ASCII_DIGITS_RE.search(txt):
            errors.append(f"{md.relative_to(ROOT).as_posix()}: contains Persian/Arabic-Indic digits")

    # 6b. Org consistency (NaaBTech standard, 2026-12-28): the README
    # brand header/footer and hygiene files must not drift back.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for needle in (
        'srcset="assets/brand/naab-gate-logo-dark.svg"',
        'src="assets/brand/naab-gate-logo-light.svg" alt="NaaB Gate" width="520"',
        "Part of [NaaB Tech](https://github.com/NaaBTech)",
    ):
        if needle not in readme:
            errors.append(f"README.md org-consistency element missing: {needle!r}")
    for rel in ("assets/brand/naab-gate-logo-light.svg",
                "assets/brand/naab-gate-logo-dark.svg"):
        if not (ROOT / rel).is_file():
            errors.append(f"missing brand asset: {rel}")
        if rel not in pkg_set:
            errors.append(f"PACKAGE_FILES missing brand asset {rel}")
    if not (ROOT / ".editorconfig").is_file():
        errors.append("missing .editorconfig (org hygiene standard)")
    gitignore_lines = {
        ln.strip() for ln in (ROOT / ".gitignore").read_text(
            encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    }
    for banned in ("dist-release/", "dist-release", "eval-reports/",
                   "eval-reports", "*.zip", "dist/", "dist"):
        if banned in gitignore_lines:
            errors.append(
                f".gitignore ignores tracked artifacts via {banned!r}")

    # 6. Optional tag consistency check (release gating only).
    if tag is not None:
        expected_tag = f"v{version}"
        if tag != expected_tag:
            errors.append(f"release tag {tag!r} does not match registry_version {expected_tag!r}")

    return version, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate NaaB Gate metadata consistency", allow_abbrev=False)
    parser.add_argument("--tag", default=None, help="optional release tag to cross-check (e.g. v1.1.2)")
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
