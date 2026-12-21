#!/usr/bin/env python3
"""Validate the NaaB Gate rule registry and generate dist/ files.

Canonical source: rules/registry/rules.json
Generated (do not hand-edit rule blocks):
  dist/apache/.htaccess                  (core module, default-enabled rules)
  dist/apache/bots.htaccess.optional     (optional bots module, off unless included)
  dist/nginx/naab-gate-maps.conf         (core maps for the Nginx http {} context)
  dist/nginx/naab-gate-server.conf       (core server{} if-blocks)
  dist/nginx/naab-gate-bots-maps.conf    (optional bots maps)
  dist/nginx/naab-gate-bots-server.conf  (optional bots server{} if-blocks)
Copied verbatim by the build:
  rules/apache/hardening.htaccess            -> dist/apache/hardening.htaccess.optional
  rules/profiles/wordpress.htaccess          -> dist/apache/wordpress.htaccess.optional
  rules/nginx/hardening.conf                 -> dist/nginx/naab-gate-hardening.conf

Usage: python scripts/build.py [--check]
  --check  validate only; fail if generated files differ from what is on disk.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
DIST = ROOT / "dist" / "apache"

REQUIRED_FIELDS = [
    "id", "name", "category", "module", "target", "pattern", "severity",
    "confidence", "default_enabled", "description", "rationale",
    "compatibility_notes", "false_positive_scenarios", "exclusion_env",
    "references", "positive_examples", "negative_examples", "last_reviewed",
]
SEVERITIES = {"critical", "high", "medium", "low"}
CONFIDENCES = {"high", "medium", "low"}
MODULES = {"core", "bots"}
TARGETS = {
    "QUERY_STRING", "REQUEST_URI", "HTTP_USER_AGENT", "HTTP_REFERER",
    "HTTP_COOKIE", "REQUEST_METHOD", "THE_REQUEST",
}


def load_registry():
    with open(REGISTRY, encoding="utf-8") as fh:
        return json.load(fh)


def validate(data):
    errors = []
    # registry_version is embedded verbatim in every generated BEGIN/END
    # marker line, so it must be a clean semver-like token (no whitespace,
    # newlines, or other config-injection characters).
    version = data.get("registry_version", "")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", str(version)):
        errors.append(
            f"bad registry_version {version!r} (expected semver-like X.Y.Z[-pre][+build]; "
            "it is embedded in generated marker lines)")
    rules = data.get("rules", [])
    ids = [r.get("id", "") for r in rules]
    if len(ids) != len(set(ids)):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        errors.append(f"duplicate rule IDs: {dupes}")
    for rule in rules:
        rid = rule.get("id", "<missing>")
        for field in REQUIRED_FIELDS:
            if field not in rule or rule[field] in ("", None):
                errors.append(f"{rid}: missing/empty field '{field}'")
        if rule.get("severity") not in SEVERITIES:
            errors.append(f"{rid}: bad severity {rule.get('severity')!r}")
        if rule.get("confidence") not in CONFIDENCES:
            errors.append(f"{rid}: bad confidence {rule.get('confidence')!r}")
        if rule.get("module") not in MODULES:
            errors.append(f"{rid}: bad module {rule.get('module')!r}")
        if rule.get("target") not in TARGETS:
            errors.append(f"{rid}: bad target {rule.get('target')!r}")
        if rule.get("apache_match") not in (None, "rule_pattern"):
            errors.append(f"{rid}: bad apache_match {rule.get('apache_match')!r}")
        if rule.get("apache_match") == "rule_pattern" and rule.get("target") != "REQUEST_URI":
            errors.append(f"{rid}: apache_match=rule_pattern requires target REQUEST_URI")
        if not re.fullmatch(r"NG-\d{3,}", rid):
            errors.append(f"{rid}: malformed rule ID (expected NG-<number>)")
        for text_field in ("name",):
            if any(ch in str(rule.get(text_field, "")) for ch in "\r\n"):
                errors.append(f"{rid}: {text_field} contains a newline (generated-config injection hazard)")
        pattern = rule.get("pattern", "")
        if " " in pattern or "\t" in pattern:
            errors.append(f"{rid}: pattern contains a literal space or tab (Apache config token would break)")
        if "#" in pattern:
            errors.append(f"{rid}: pattern contains '#' (config comment/delimiter hazard)")
        if any(ch in pattern for ch in "\r\n\""):
            errors.append(f"{rid}: pattern contains newline/carriage-return/double-quote (generated-config injection hazard)")
        if pattern.endswith("\\"):
            errors.append(f"{rid}: pattern ends with trailing backslash (Nginx quoted-map escape hazard)")
        expected_env = "NAAB_GATE_EXCLUDE_" + rid.replace("-", "")
        if rid.startswith("NG-") and rule.get("exclusion_env") != expected_env:
            errors.append(f"{rid}: exclusion_env should be {expected_env}")
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            errors.append(f"{rid}: pattern does not compile under Python re (smoke check): {exc}")
            continue
        for ex in rule.get("positive_examples", []):
            if not rx.search(ex):
                errors.append(f"{rid}: POSITIVE example does not match: {ex[:80]!r}")
        for ex in rule.get("negative_examples", []):
            if rx.search(ex):
                errors.append(f"{rid}: NEGATIVE example unexpectedly matches: {ex[:80]!r}")
        if not rule.get("positive_examples"):
            errors.append(f"{rid}: no positive examples")
        if not rule.get("negative_examples"):
            errors.append(f"{rid}: no negative examples")
    return errors


def render_block(rules, version, optional):
    lines = []
    title = "OPTIONAL BOTS MODULE (not included by default)" if optional else "CORE"
    lines.append(f"# BEGIN NAAB GATE {version} [{title}]")
    lines.append("# NaaB Gate - Lightweight Web Request Firewall - (c) NaaB Tech")
    lines.append("# Stop malicious requests before they reach your application.")
    if optional:
        lines.append("# OPTIONAL: User-Agent / Referer based friction rules only.")
        lines.append("# These signals are attacker-controlled and trivially spoofed;")
        lines.append("# they are noise reduction, never a security boundary.")
    lines.append("# Requirements: Apache 2.4, mod_rewrite, .htaccess enabled (AllowOverride).")
    lines.append("# Limitation: this edition inspects URL, query string and selected")
    lines.append("# headers only. It does NOT inspect the request body (POST data).")
    lines.append("# Emergency off-switch (place BEFORE this block, inside IfModule mod_rewrite.c):")
    lines.append("#   RewriteRule .* - [E=NAAB_GATE_DISABLE:1]")
    lines.append("# Per-rule opt-out (place BEFORE this block), e.g. NG-003 everywhere:")
    lines.append("#   RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]")
    lines.append("# Scoped opt-out (only under /search/):")
    lines.append("#   RewriteCond %{REQUEST_URI} ^/search/ [NC]")
    lines.append("#   RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]")
    lines.append("# NOTE: do not use SetEnv for exclusions. mod_env applies SetEnv at")
    lines.append("# fixup time, after per-directory rewrite has run, so %{ENV:...} checks")
    lines.append("# would see an empty value on the first pass (verified on Apache 2.4.72).")
    lines.append("")
    lines.append("<IfModule mod_rewrite.c>")
    lines.append("RewriteEngine On")
    for rule in rules:
        lines.append("")
        lines.append(f"# {rule['id']} {rule['name']} [{rule['severity']}/{rule['confidence']}]")
        lines.append("RewriteCond %{ENV:NAAB_GATE_DISABLE} !^1$")
        lines.append(f"RewriteCond %{{ENV:{rule['exclusion_env']}}} !^1$")
        if rule.get("apache_match") == "rule_pattern":
            # Pattern matches the per-directory local path (no leading slash,
            # no query string) — see NG-027 rationale in the registry.
            # [NC] is required for parity with RewriteCond [NC] and Nginx ~*.
            lines.append(f"RewriteRule {rule['pattern']} - [NC,F,E=NAAB_GATE_RULE:{rule['id']}]")
        else:
            lines.append(f"RewriteCond %{{{rule['target']}}} {rule['pattern']} [NC]")
            lines.append(f"RewriteRule .* - [F,E=NAAB_GATE_RULE:{rule['id']}]")
    lines.append("")
    lines.append("</IfModule>")
    lines.append("")
    lines.append(f"# END NAAB GATE {version}")
    return "\n".join(lines) + "\n"


NGINX_DIR = ROOT / "dist" / "nginx"

# Registry target -> nginx variable. REQUEST_URI and THE_REQUEST both map to
# $request_uri (raw, undecoded request target incl. query string) except
# rule_pattern rules (NG-027), which match the normalized path only ($uri).
NGINX_TARGET_VARS = {
    "QUERY_STRING": "$args",
    "REQUEST_URI": "$request_uri",
    "THE_REQUEST": "$request_uri",
    "HTTP_COOKIE": "$http_cookie",
    "REQUEST_METHOD": "$request_method",
    "HTTP_USER_AGENT": "$http_user_agent",
    "HTTP_REFERER": "$http_referer",
}


def _nginx_var(rule):
    if rule.get("apache_match") == "rule_pattern":
        return "$uri"
    return NGINX_TARGET_VARS[rule["target"]]


def _nginx_id_var(rule):
    return "$naab_" + rule["id"].replace("-", "").lower()


def render_nginx_maps(rules, version, optional):
    title = "OPTIONAL BOTS MODULE (not included by default)" if optional else "CORE"
    lines = [
        f"# BEGIN NAAB GATE {version} [NGINX MAPS: {title}]",
        "# NaaB Gate - Lightweight Web Request Firewall - (c) NaaB Tech",
        "# Include in the http {} context. Generated from rules/registry/rules.json;",
        "# do not edit by hand (re-run python scripts/build.py).",
        "# Each map yields the rule ID when its pattern matches, else empty.",
        "",
    ]
    for rule in rules:
        lines.append(f"# {rule['id']} {rule['name']} [{rule['severity']}/{rule['confidence']}]")
        lines.append(f"map {_nginx_var(rule)} {_nginx_id_var(rule)} {{")
        lines.append(f'    "~*{rule["pattern"]}" "{rule["id"]}";')
        lines.append('    default "";')
        lines.append("}")
        lines.append("")
    lines.append(f"# END NAAB GATE {version}")
    return "\n".join(lines) + "\n"


def render_nginx_server(rules, version, optional):
    title = "OPTIONAL BOTS MODULE (not included by default)" if optional else "CORE"
    lines = [
        f"# BEGIN NAAB GATE {version} [NGINX SERVER: {title}]",
        "# Include inside server {} (evaluated in rewrite phase, before locations).",
        "# Comment out a rule's if-block (and its map) to exclude that single rule;",
        "# regeneration restores it. Log $naab_rule to attribute blocks (see docs/en/nginx.md).",
        "",
    ]
    for rule in rules:
        lines.append(f"# {rule['id']} ({_nginx_var(rule)})")
        lines.append(f"if ({_nginx_id_var(rule)}) {{ set $naab_rule {rule['id']}; return 403; }}")
        lines.append("")
    lines.append(f"# END NAAB GATE {version}")
    return "\n".join(lines) + "\n"


COMPANIONS = [
    ("rules/apache/hardening.htaccess", DIST / "hardening.htaccess.optional"),
    ("rules/profiles/wordpress.htaccess", DIST / "wordpress.htaccess.optional"),
    ("rules/nginx/hardening.conf", NGINX_DIR / "naab-gate-hardening.conf"),
]


def companion_sources(root=ROOT):
    return [(root / src, dst) for src, dst in COMPANIONS]


def missing_companions(root=ROOT):
    return [str(src) for src, _dst in companion_sources(root) if not src.exists()]


def main():
    check_only = "--check" in sys.argv
    data = load_registry()
    version = data.get("registry_version", "0.0.0")
    errors = validate(data)
    if errors:
        print("REGISTRY VALIDATION FAILED:")
        for e in errors:
            print(" -", e)
        return 1
    rules = data["rules"]
    core = [r for r in rules if r["module"] == "core" and r["default_enabled"]]
    bots = [r for r in rules if r["module"] == "bots"]
    outputs = {
        DIST / ".htaccess": render_block(core, version, optional=False),
        DIST / "bots.htaccess.optional": render_block(bots, version, optional=True),
        NGINX_DIR / "naab-gate-maps.conf": render_nginx_maps(core, version, optional=False),
        NGINX_DIR / "naab-gate-server.conf": render_nginx_server(core, version, optional=False),
        NGINX_DIR / "naab-gate-bots-maps.conf": render_nginx_maps(bots, version, optional=True),
        NGINX_DIR / "naab-gate-bots-server.conf": render_nginx_server(bots, version, optional=True),
    }
    # Verbatim-copied companions (not registry-generated). Required inputs:
    # a missing companion fails the build/check closed (audit P2) instead of
    # silently leaving a stale dist artifact in place.
    missing = missing_companions()
    if missing:
        print("BUILD FAILED: required companion source(s) missing:")
        for src in missing:
            print(" -", src)
        return 1
    for src, dst_path in companion_sources():
        outputs[dst_path] = src.read_text(encoding="utf-8")

    DIST.mkdir(parents=True, exist_ok=True)
    NGINX_DIR.mkdir(parents=True, exist_ok=True)
    changed = []
    for path, content in outputs.items():
        # LF line endings for Apache portability on Linux shared hosting.
        content = content.replace("\r\n", "\n")
        if check_only:
            current = path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.exists() else None
            if current != content:
                changed.append(str(path))
        else:
            if not path.exists() or path.read_text(encoding="utf-8").replace("\r\n", "\n") != content:
                changed.append(str(path))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode("utf-8"))
    if check_only and changed:
        print("--check FAILED: generated files out of date:")
        for c in changed:
            print(" -", c)
        print("Run: python scripts/build.py")
        return 1
    print(f"OK: {len(rules)} rules validated ({len(core)} core enabled, {len(bots)} optional bots).")
    print("Generated:", ", ".join(p.name for p in outputs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
