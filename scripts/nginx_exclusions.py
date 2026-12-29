#!/usr/bin/env python3
"""Validate and compile user-managed NaaB Gate Nginx exclusions.

Reads config/nginx/exclusions.json (never modified by build.py), validates
every entry against the canonical rule registry (unknown rule IDs, malformed
hosts/methods/paths, missing reasons, and injection characters fail closed),
and deterministically renders dist/nginx/naab-gate-exclusions-maps.conf.

Precedence in Nginx server config:
  disabled mode > per-rule exclusion > monitor / blocking mode

Usage:
  python scripts/nginx_exclusions.py [--config PATH] [--output PATH] [--check]
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY = ROOT / "rules" / "registry" / "rules.json"
DEFAULT_CONFIG = ROOT / "config" / "nginx" / "exclusions.json"
DEFAULT_OUTPUT = ROOT / "dist" / "nginx" / "naab-gate-exclusions-maps.conf"

SUPPORTED_SCHEMA_VERSION = 1
ALLOWED_METHODS = {
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
}
# Host keys are matched against $server_name, i.e. the FIRST server_name
# of the matched vhost, verbatim: a wildcard vhost's first name is the
# literal "*.example.org" and a catch-all's is "_", so both spellings are
# valid keys (escaped in the generated regex, never wildcard-expanded).
# A single trailing dot (example.org.) is accepted and normalized.
HOST_RE = re.compile(
    r"^(?:_|\*\.[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?|"
    r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?)$")
ALLOWED_ENTRY_KEYS = {"rule", "hosts", "path_prefix", "methods", "reason"}


class ExclusionError(Exception):
    pass


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def load_json(path):
    path = pathlib.Path(path)
    try:
        return json.loads(path.read_text(encoding="utf-8"),
                          object_pairs_hook=_reject_duplicate_keys)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ExclusionError(f"cannot read JSON {path}: {exc}") from exc


def validate_exclusions(data, valid_rule_ids):
    """Return a list of validation errors (empty when valid)."""
    errors = []
    if not isinstance(data, dict):
        return ["exclusions config root must be a JSON object"]
    unknown_root = sorted(set(data) - {"schema_version", "description", "exclusions"})
    if unknown_root:
        errors.append(f"unknown root key(s): {unknown_root} (typo would silently drop exclusions)")
    schema_ver = data.get("schema_version")
    if type(schema_ver) is not int or schema_ver != SUPPORTED_SCHEMA_VERSION:
        errors.append(
            f"unsupported schema_version {schema_ver!r} "
            f"(expected {SUPPORTED_SCHEMA_VERSION})")
    entries = data.get("exclusions")
    if not isinstance(entries, list):
        errors.append("'exclusions' must be a JSON array")
        return errors

    for idx, entry in enumerate(entries):
        label = f"exclusions[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{label}: entry must be an object")
            continue
        unknown_keys = sorted(set(entry) - ALLOWED_ENTRY_KEYS)
        if unknown_keys:
            errors.append(f"{label}: unknown key(s): {unknown_keys}")
        rid = entry.get("rule")
        if not isinstance(rid, str) or rid not in valid_rule_ids:
            errors.append(f"{label}: unknown rule ID {rid!r}")
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"{label}: non-empty 'reason' string is required")
        elif any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in reason):
            errors.append(f"{label}: 'reason' must not contain control characters")
        elif len(reason) > 500:
            errors.append(f"{label}: 'reason' too long ({len(reason)} > 500)")

        hosts = entry.get("hosts")
        if hosts is not None:
            if not isinstance(hosts, list) or not hosts:
                errors.append(f"{label}: 'hosts' must be a non-empty array when provided")
            elif len(hosts) > 32:
                errors.append(
                    f"{label}: too many hosts ({len(hosts)} > 32; the rendered "
                    "map line must stay within Nginx config parameter limits)")
            else:
                for h in hosts:
                    if not isinstance(h, str) or len(h) > 253 or \
                            not HOST_RE.fullmatch(h) or ".." in h:
                        errors.append(f"{label}: invalid hostname {h!r}")

        methods = entry.get("methods")
        if methods is not None:
            if not isinstance(methods, list) or not methods:
                errors.append(f"{label}: 'methods' must be a non-empty array when provided")
            else:
                for m in methods:
                    if not isinstance(m, str) or m.upper() not in ALLOWED_METHODS:
                        errors.append(
                            f"{label}: invalid/disallowed HTTP method {m!r} "
                            f"(allowed: {sorted(ALLOWED_METHODS)})")

        path_prefix = entry.get("path_prefix")
        if path_prefix is not None:
            if not isinstance(path_prefix, str) or not path_prefix.startswith("/"):
                errors.append(f"{label}: 'path_prefix' must be a string starting with '/'")
            elif ".." in path_prefix:
                errors.append(f"{label}: 'path_prefix' must not contain '..'")
            elif len(path_prefix) > 512:
                errors.append(f"{label}: 'path_prefix' too long ({len(path_prefix)} > 512)")
            elif any(ch in path_prefix for ch in "\r\n\t \"'$;#|\\") or \
                    any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in path_prefix):
                # Backslash is forbidden: Nginx unescapes \\ inside quoted
                # map keys before PCRE sees it, so "/\\d" would silently
                # become the regex class \d and exclude digit paths.
                errors.append(
                    f"{label}: 'path_prefix' contains forbidden character(s) "
                    f"(whitespace, quote, $, ;, #, |, backslash, control)")
    # Exact-duplicate entries are almost certainly a copy/paste mistake.
    seen = set()
    for idx, entry in enumerate(entries):
        if isinstance(entry, dict):
            key = json.dumps(entry, sort_keys=True)
            if key in seen:
                errors.append(f"exclusions[{idx}]: exact duplicate of an earlier entry")
            seen.add(key)
    if len(entries) > 256:
        errors.append(f"too many exclusions ({len(entries)} > 256; map regex cost per request)")
    return errors


def exclusion_warnings(data):
    """Non-fatal warnings for over-broad exclusions (never silently global)."""
    warnings = []
    for idx, entry in enumerate(data.get("exclusions", []) if isinstance(data, dict) else []):
        if not isinstance(entry, dict):
            continue
        scoped = bool(entry.get("hosts") or entry.get("methods")
                      or (entry.get("path_prefix") not in (None, "", "/")))
        if not scoped:
            warnings.append(
                f"exclusions[{idx}]: {entry.get('rule')} is excluded GLOBALLY "
                f"(all hosts, methods and paths) - add hosts/methods/path_prefix "
                f"to scope it, or confirm this is intentional")
    return warnings


def _excl_var(rule_id):
    return "$naab_excl_" + rule_id.replace("-", "").lower()


def _escape_nginx_regex(text):
    # Escape regex metacharacters cleanly for double-quoted Nginx map keys.
    escaped = re.escape(text)
    return escaped.replace('"', r'\"')


def _entry_to_map_pattern(entry):
    hosts = entry.get("hosts")
    if hosts:
        # Normalize: lowercase, strip one trailing dot, then allow an
        # optional trailing dot in $server_name so example.org and
        # example.org. entries both match either configured spelling.
        normalized = sorted({h.lower().rstrip(".") for h in hosts})
        host_part = "(?:" + "|".join(
            _escape_nginx_regex(h) + r"\.?" for h in normalized) + ")"
    else:
        host_part = "[^|]*"

    methods = entry.get("methods")
    if methods:
        method_part = "(?:" + "|".join(sorted({m.upper() for m in methods})) + ")"
    else:
        method_part = "[^|]*"

    path_prefix = entry.get("path_prefix")
    if not path_prefix:
        path_part = "/.*"
    elif path_prefix == "/":
        path_part = "/.*"
    elif path_prefix.endswith("/"):
        path_part = _escape_nginx_regex(path_prefix) + ".*"
    else:
        # Segment boundary so "/search" matches "/search", "/search/", and
        # "/search/results", without matching "/search-admin".
        path_part = _escape_nginx_regex(path_prefix) + "(?:/.*|$)"

    # Host/method are case-insensitive; the path is NOT (case-sensitive
    # backends must not inherit a /Admin exclusion on /admin).
    return f"~^(?i:{host_part}\\|{method_part})\\|{path_part}$"


def render_exclusions_maps(rules, exclusions_data, version):
    """Render deterministic Nginx map definitions for every rule's exclusion var."""
    by_rule = {r["id"]: [] for r in rules}
    for entry in exclusions_data.get("exclusions", []):
        by_rule[entry["rule"]].append(entry)

    lines = [
        f"# BEGIN NAAB GATE {version} [NGINX EXCLUSIONS MAPS]",
        "# Generated from config/nginx/exclusions.json and rules/registry/rules.json.",
        "# Do NOT edit this file by hand. Edit config/nginx/exclusions.json and re-run:",
        "#   python scripts/build.py   (or python scripts/nginx_exclusions.py)",
        "# Include in the http {} context alongside naab-gate-maps.conf.",
        '# Key format: "$server_name|$request_method|$uri" (config-controlled vhost',
        '# name, not the attacker-controlled Host header; normalized path).',
        '# $server_name is the FIRST server_name of the matched vhost only:',
        '# for "server_name example.org *.example.org;" the key is example.org;',
        '# a wildcard-first vhost keys on the literal *.example.org and a',
        '# catch-all on _. List that first name in exclusions.json hosts.',
        '# Trailing-dot spellings (example.org.) match the same entry.',
        "",
    ]
    for rule in rules:
        rid = rule["id"]
        entries = by_rule[rid]
        lines.append(f"map \"$server_name|$request_method|$uri\" {_excl_var(rid)} {{")
        lines.append('    default "";')
        for entry in entries:
            reason = entry["reason"].strip()
            lines.append(f"    # {reason}")
            lines.append(f'    "{_entry_to_map_pattern(entry)}" "1";')
        lines.append("}")
    lines.append("")
    lines.append(f"# END NAAB GATE {version}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate and compile NaaB Gate Nginx exclusions", allow_abbrev=False)
    parser.add_argument("--registry", default=str(DEFAULT_REGISTRY))
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--check", action="store_true",
                        help="validate only; fail if output differs from disk")
    args = parser.parse_args(argv)

    try:
        registry = load_json(args.registry)
        exclusions = load_json(args.config)
    except ExclusionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not isinstance(registry, dict) or not isinstance(registry.get("rules"), list) \
            or not all(isinstance(r, dict) and isinstance(r.get("id"), str)
                       for r in registry["rules"]):
        print("ERROR: registry must be an object with a 'rules' array of "
              "objects carrying string 'id's", file=sys.stderr)
        return 1
    version = registry.get("registry_version")
    if not isinstance(version, str) or not re.fullmatch(
            r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version):
        print(f"ERROR: registry_version {version!r} is not a clean semver "
              "token; refusing to embed it in generated markers", file=sys.stderr)
        return 1
    rules = registry["rules"]
    valid_ids = {r["id"] for r in rules}
    errors = validate_exclusions(exclusions, valid_ids)
    if errors:
        print("NGINX EXCLUSIONS VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(" -", err, file=sys.stderr)
        return 1

    for warning in exclusion_warnings(exclusions):
        print(f"WARNING: {warning}", file=sys.stderr)
    rendered = render_exclusions_maps(rules, exclusions, version)
    if any(len(line) > 3400 for line in rendered.splitlines()):
        print("ERROR: rendered exclusions map line exceeds 3400 chars "
              "(Nginx config parameter limit); split the entry", file=sys.stderr)
        return 1
    out_path = pathlib.Path(args.output)
    for src_label, src in (("config", args.config), ("registry", args.registry)):
        if out_path.resolve() == pathlib.Path(src).resolve():
            print(f"ERROR: --output must not alias the {src_label} file "
                  f"({src}); refusing to destroy it", file=sys.stderr)
            return 1
    if args.check:
        current = out_path.read_text(encoding="utf-8").replace("\r\n", "\n") if out_path.exists() else None
        if current != rendered:
            print(f"--check FAILED: {out_path} is out of date with {args.config}", file=sys.stderr)
            return 1
        print(f"OK: {len(exclusions['exclusions'])} Nginx exclusion(s) validated; {out_path.name} up to date.")
        return 0

    if out_path.is_dir():
        print(f"ERROR: --output is a directory: {out_path}", file=sys.stderr)
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp (O_EXCL, unpredictable): a pre-planted symlink at a fixed
    # tmp name must not redirect the write or change another file's mode.
    fd, tmp_name = tempfile.mkstemp(prefix=".naabgate-excl-", suffix=".tmp",
                                    dir=str(out_path.parent))
    tmp = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(rendered.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if out_path.exists() and not out_path.is_symlink():
            shutil.copymode(out_path, tmp)
        else:
            os.chmod(tmp, 0o644)
        os.replace(tmp, out_path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    print(f"OK: {len(exclusions['exclusions'])} Nginx exclusion(s) validated -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
