# Release Process and Versioning Policy

## 1. Semantic Versioning (SemVer)

- **MAJOR (`X.0.0`):** breaking configuration, marker grammar, or incompatible rule-ID changes.
- **MINOR (`x.Y.0`):** backward-compatible features (e.g. execution modes, Nginx exclusions, installer utilities).
- **PATCH (`x.y.Z`):** backward-compatible bug fixes, security fixes, and documentation corrections.

Single source of truth for the version: **`rules/registry/rules.json` (`registry_version`)**. All generated Apache/Nginx headers, release archives, `MANIFEST.json`, and `scripts/validate_metadata.py` derive from or check against this value.

## 2. Changelog structure

`CHANGELOG.md` follows Keep a Changelog conventions (newest first), keeping `[Unreleased]` at the top and clearly grouping: `Added`, `Changed`, `Fixed`, `Security`, `Deprecated`, `Removed`, and `Known limitations`.

## 3. Release validation checklist

Run `.github/workflows/release-validate.yml` (`workflow_dispatch`, optionally passing `expected_tag: vX.Y.Z`) and verify:

1. `python scripts/build.py --check`
2. `python scripts/nginx_exclusions.py --check`
3. `python -m unittest discover -s tests/unit -v`
4. `python tests/security/check_regex_safety.py --budget-ms 50`
5. `python tests/fuzz/fuzz_rules.py --seed 42 --iterations 1000 --budget-ms 50`
6. `python scripts/evaluate_rules.py --fail-on-fp --output-dir eval-reports`
7. `python scripts/check_links.py`
8. `python scripts/validate_metadata.py --tag vX.Y.Z`
9. Real Apache integration (`tests/integration/run_apache_tests.py`)
10. Real Nginx integration (`tests/integration/run_nginx_tests.py`)
11. Reproducible build & verification (`python scripts/package_release.py --build-and-verify` to rebuild `dist-release/`, or `--verify` to verify the tracked artifacts) + `sha256sum -c SHA256SUMS`

## 4. Reproducible artifacts & integrity

`scripts/package_release.py` produces:

- `naab-gate-<version>-apache.zip` — byte-reproducible across OSes (fixed timestamps, LF line endings, Unix creator system, symlink refusal). Despite the `-apache` name it contains both editions plus registry/build tooling (78 members at 1.1.2); renaming the archive is an owner decision.
- `SHA256SUMS` — LF-clean SHA-256 checksum for verification via `sha256sum -c SHA256SUMS`.
- `MANIFEST.json` — version, source Git commit SHA, builder Python/platform, archive size & checksum, and zero-runtime-dependency SBOM-lite summary.

> **Signing note:** release archives are checksummed (`SHA256SUMS`) and tags are **annotated** (GPG/Sigstore signing is not claimed unless explicitly configured and verified).

## 5. Security releases

1. Coordinate privately per [SECURITY.md](../../SECURITY.md) (do not disclose unpatched bypasses publicly).
2. Fix on a private/isolated branch with a narrow change and regression test (unit + real Apache/Nginx).
3. Bump **PATCH** version (e.g. `1.0.x`), update `CHANGELOG.md` under `Security`, document upgrade and rollback steps (`scripts/install.py` / `scripts/install_nginx.py` backups).
4. Verify all CI + release-validation checks on the exact commit before tagging and publishing.
5. Never move an existing published release tag once users have consumed it. (Historical exception: the v1.0.0 tag was re-pointed during its initial release alignment before broad consumption, as recorded in CHANGELOG; that is not a precedent.)
