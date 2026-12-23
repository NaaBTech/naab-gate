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
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY = ROOT / "rules" / "registry" / "rules.json"
DEFAULT_CONFIG = ROOT / "config" / "nginx" / "exclusions.json"
DEFAULT_OUTPUT = ROOT / "dist" / "nginx" / "naab-gate-exclusions-maps.conf"

SUPPORTED_SCHEMA_VERSION = 1
ALLOWED_METHODS = {
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
}
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
ALLOWED_ENTRY_KEYS = {"rule", "hosts", "path_prefix", "methods", "reason"}


class ExclusionError(Exception):
    pass


def load_json(path):
    path = pathlib.Path(path)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExclusionError(f"cannot read JSON {path}: {exc}") from exc


def validate_exclusions(data, valid_rule_ids):
    """Return a list of validation errors (empty when valid)."""
    errors = []
    if not isinstance(data, dict):
        return ["exclusions config root must be a JSON object"]
    schema_ver = data.get("schema_version")
    if schema_ver != SUPPORTED_SCHEMA_VERSION:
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
        elif any(ch in reason for ch in "\r\n"):
            errors.append(f"{label}: 'reason' must not contain newlines")

        hosts = entry.get("hosts")
        if hosts is not None:
            if not isinstance(hosts, list) or not hosts:
                errors.append(f"{label}: 'hosts' must be a non-empty array when provided")
            else:
                for h in hosts:
                    if not isinstance(h, str) or not HOST_RE.fullmatch(h) or ".." in h:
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
            elif any(ch in path_prefix for ch in "\r\n\t \"'$;#|"):
                errors.append(
                    f"{label}: 'path_prefix' contains forbidden character(s) "
                    f"(whitespace, quote, $, ;, #, |, control)")
    return errors


def _excl_var(rule_id):
    return "$naab_excl_" + rule_id.replace("-", "").lower()


def _escape_nginx_regex(text):
    # Escape regex metacharacters cleanly for double-quoted Nginx map keys.
    escaped = re.escape(text)
    return escaped.replace('"', r'\"')


def _entry_to_map_pattern(entry):
    hosts = entry.get("hosts")
    if hosts:
        host_part = "(?:" + "|".join(_escape_nginx_regex(h.lower()) for h in sorted(set(hosts))) + ")"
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

    return f"~*^{host_part}\\|{method_part}\\|{path_part}$"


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
        '# Key format: "$host|$request_method|$uri" (normalized path, no query string).',
        "",
    ]
    for rule in rules:
        rid = rule["id"]
        entries = by_rule[rid]
        lines.append(f"map \"$host|$request_method|$uri\" {_excl_var(rid)} {{")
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
        description="Validate and compile NaaB Gate Nginx exclusions")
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

    rules = registry.get("rules", [])
    valid_ids = {r["id"] for r in rules}
    errors = validate_exclusions(exclusions, valid_ids)
    if errors:
        print("NGINX EXCLUSIONS VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(" -", err, file=sys.stderr)
        return 1

    rendered = render_exclusions_maps(
        rules, exclusions, registry.get("registry_version", "0.0.0"))
    out_path = pathlib.Path(args.output)
    if args.check:
        current = out_path.read_text(encoding="utf-8").replace("\r\n", "\n") if out_path.exists() else None
        if current != rendered:
            print(f"--check FAILED: {out_path} is out of date with {args.config}", file=sys.stderr)
            return 1
        print(f"OK: {len(exclusions['exclusions'])} Nginx exclusion(s) validated; {out_path.name} up to date.")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(rendered.encode("utf-8"))
    print(f"OK: {len(exclusions['exclusions'])} Nginx exclusion(s) validated -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
