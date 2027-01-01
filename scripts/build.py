#!/usr/bin/env python3
"""Validate the NaaB Gate rule registry and generate dist/ files.

Canonical source: rules/registry/rules.json
User-managed exclusions: config/nginx/exclusions.json
Generated (do not hand-edit rule blocks):
  dist/apache/.htaccess                    (core module, default-enabled rules)
  dist/apache/bots.htaccess.optional       (optional bots module, off unless included)
  dist/apache/cookie.htaccess.optional     (optional limited cookie module, off unless included)
  dist/nginx/naab-gate-mode.conf           (default $naab_mode map for http {})
  dist/nginx/naab-gate-maps.conf           (core maps for the Nginx http {} context)
  dist/nginx/naab-gate-exclusions-maps.conf (compiled from config/nginx/exclusions.json)
  dist/nginx/naab-gate-server.conf         (core server{} mode + exclusion + enforcement)
  dist/nginx/naab-gate-bots-maps.conf      (optional bots maps)
  dist/nginx/naab-gate-bots-server.conf    (optional bots server{} rules)
  dist/nginx/naab-gate-cookie-maps.conf    (optional limited cookie maps)
  dist/nginx/naab-gate-cookie-server.conf  (optional limited cookie server{} rules)
Copied verbatim by the build:
  rules/apache/hardening.htaccess          -> dist/apache/hardening.htaccess.optional
  rules/apache/logging.conf                -> dist/apache/naab-gate-logging.conf
  rules/profiles/wordpress.htaccess        -> dist/apache/wordpress.htaccess.optional
  rules/nginx/hardening.conf               -> dist/nginx/naab-gate-hardening.conf
  rules/nginx/logging.conf                 -> dist/nginx/naab-gate-logging.conf

Usage: python scripts/build.py [--check]
  --check  validate only; fail if generated files differ from what is on disk.
"""
import argparse
import json
import os
import pathlib
import re
import sys
import tempfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import nginx_exclusions  # noqa: E402

ROOT = SCRIPT_DIR.parent
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
DIST = ROOT / "dist" / "apache"
NGINX_DIR = ROOT / "dist" / "nginx"
NGINX_EXCLUSIONS_CONFIG = ROOT / "config" / "nginx" / "exclusions.json"

REQUIRED_FIELDS = [
    "id", "name", "category", "module", "target", "pattern", "severity",
    "confidence", "default_enabled", "description", "rationale",
    "compatibility_notes", "false_positive_scenarios", "exclusion_env",
    "references", "positive_examples", "negative_examples", "last_reviewed",
]
SEVERITIES = {"critical", "high", "medium", "low"}
CONFIDENCES = {"high", "medium", "low"}
MODULES = {"core", "bots", "cookie"}
TARGETS = {
    "QUERY_STRING", "REQUEST_URI", "HTTP_USER_AGENT", "HTTP_REFERER",
    "HTTP_COOKIE", "REQUEST_METHOD", "THE_REQUEST",
}
META_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")

# Targets whose subject is the RAW (still percent-encoded) request text.
# PHP decodes the query string (and cookie values) exactly once before the
# application sees them, so a signature written in decoded form ("union")
# must also match any single percent-encoded spelling ("%75nion",
# "%55nion", "unio%6e", ...). build.py therefore expands literal
# letters (both encoded cases), digits, escaped/unescaped literal
# punctuation, \\d/\\w, and positive character classes in raw-target
# patterns to their %XX spellings at generation time (see
# expand_encoded); the registry stays readable and canonical.
# REQUEST_URI rules match the decoded/normalized path on both editions
# (Apache %{REQUEST_URI}, Nginx $uri), and REQUEST_METHOD / HTTP_USER_AGENT
# are not percent-decoded by the backend, so they are not expanded.
RAW_TARGETS = {"QUERY_STRING", "THE_REQUEST", "HTTP_COOKIE", "HTTP_REFERER"}
_HEX = set("0123456789abcdefABCDEF")


# Encoded-spelling alternatives for character classes / class escapes.
# A decoded character c may arrive raw or as %XX; for a SET of characters
# the %XX form is constrained to exactly the hex spellings of set members
# (never "%[0-9a-f]{2}", which would match any encoded byte).
_WORD_RANGES = [(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)]
_DIGIT_RANGES = [(0x30, 0x39)]
# Unescaped punctuation that is a literal in regex syntax and decodes
# meaningfully in PHP (%XX -> the character). Syntactic characters
# ( ) | ? * + { } ^ $ . [ ] are never in this set: unescaped they are
# regex operators, and literal uses in the registry are backslash-escaped.
_LITERAL_PUNCT = set("/&;=<>:!'`~,-_@")


def _hex_alt(ranges):
    """Regex (without the leading %) matching the two hex digits of any
    byte value in the given inclusive ranges, either hex-letter case."""
    values = sorted({v for lo, hi in ranges for v in range(lo, hi + 1)})
    by_high = {}
    for v in values:
        by_high.setdefault(v >> 4, []).append(v & 0xF)
    parts = []
    for high in sorted(by_high):
        lows = by_high[high]
        if len(lows) == 16:
            parts.append(f"{high:x}[0-9a-fA-F]")
            continue
        # Split into contiguous runs of low nibbles, one class per run.
        runs = []
        for n in lows:
            if runs and n == runs[-1][-1] + 1:
                runs[-1].append(n)
            else:
                runs.append([n])
        for run in runs:
            if len(run) == 1:
                c = f"{run[0]:x}"
                parts.append(f"{high:x}[{c}{c.upper()}]" if c.isalpha()
                             else f"{high:x}{c}")
            elif run[0] <= 9 and run[-1] >= 10:
                hi_c = f"{run[-1]:x}"
                alpha = "aA" if run[-1] == 10 else f"a-{hi_c}A-{hi_c.upper()}"
                parts.append(f"{high:x}[{run[0]:x}-9{alpha}]")
            elif run[0] >= 10:
                lo_c, hi_c = f"{run[0]:x}", f"{run[-1]:x}"
                parts.append(f"{high:x}[{lo_c}-{hi_c}{lo_c.upper()}-{hi_c.upper()}]")
            else:
                parts.append(f"{high:x}[{run[0]:x}-{run[-1]:x}]")
    if len(parts) == 1:
        return parts[0]
    return "(?:" + "|".join(parts) + ")"


def _parse_class(pattern, i):
    """Parse a [...] class at pattern[i]. Return (raw, ranges, ok):
    raw is the verbatim class text, ranges the decoded-char ranges it
    denotes, ok=False when the class must be left unexpanded
    (\\s/\\S/\\W/\\D members, POSIX classes, malformed, and negated
    classes that are not word-boundary idioms -- see below). The fourth
    return value flags a negated class that expand_encoded must expand
    with decoded-boundary semantics."""
    n = len(pattern)
    j = i + 1
    negated = False
    if j < n and pattern[j] == "^":
        negated = True
        j += 1
    members = []  # list of (kind, value): kind 'char' (codepoint) or 'ranges'
    ok = True
    if j < n and pattern[j] == "]":
        # A ']' immediately after '[' or '[^' is a literal member.
        members.append(("char", ord("]")))
        j += 1
    while j < n and pattern[j] != "]":
        if pattern[j] == "\\" and j + 1 < n:
            nxt = pattern[j + 1]
            if nxt == "w":
                members.append(("ranges", _WORD_RANGES)); j += 2; continue
            if nxt == "d":
                members.append(("ranges", _DIGIT_RANGES)); j += 2; continue
            if nxt == "x" and j + 3 < n and pattern[j + 2] in _HEX and pattern[j + 3] in _HEX:
                members.append(("char", int(pattern[j + 2:j + 4], 16))); j += 4; continue
            if nxt.isalnum():
                ok = False  # \s \S \W \D \b ...: leave the class alone
                members.append(("char", ord(nxt))); j += 2; continue
            members.append(("char", ord(nxt))); j += 2; continue
        if pattern[j] == "[" and pattern[j + 1:j + 2] == ":":
            ok = False
        # Range x-y (a '-' that is not first/last and follows a char).
        # The high endpoint may be escaped (\\xNN or \\punct).
        if (members and members[-1][0] == "char" and pattern[j] == "-"
                and j + 1 < n and pattern[j + 1] != "]"):
            hi_ch = pattern[j + 1]
            consumed = 2
            if hi_ch == "\\":
                if (j + 4 < n and pattern[j + 2] == "x"
                        and pattern[j + 3] in _HEX and pattern[j + 4] in _HEX):
                    hi_val = int(pattern[j + 3:j + 5], 16)
                    consumed = 5
                elif j + 2 < n and not pattern[j + 2].isalnum():
                    hi_val = ord(pattern[j + 2])
                    consumed = 3
                else:
                    ok = False
                    j += 1
                    continue
            else:
                hi_val = ord(hi_ch)
            lo = members.pop()[1]
            if lo > hi_val:
                ok = False
            members.append(("ranges", [(lo, hi_val)]))
            j += consumed
            continue
        members.append(("char", ord(pattern[j])))
        j += 1
    if j >= n:
        return pattern[i:], None, False, False
    raw = pattern[i:j + 1]
    if not ok or not members:
        return raw, None, False, False
    # Only expand classes whose members are all ASCII alphanumerics,
    # underscore, or literal punctuation with a meaningful %XX spelling.
    ranges = []
    for kind, value in members:
        if kind == "ranges":
            ranges.extend(value)
        elif value < 0x80 and (chr(value).isalnum() or chr(value) in "_-./&;=<>:'`~,@!^]"):
            ranges.append((value, value))
        else:
            return raw, None, False, False
    if negated:
        # Expand only word-boundary idioms ([^A-Za-z0-9_], [^A-Za-z0-9_.],
        # [^A-Za-z0-9_=], [^A-Za-z0-9_.\-&;], ...): members subset of
        # word chars plus boundary punctuation. Left unexpanded, such a
        # class matches the '%' of an encoded punctuation mark and then
        # strands the keyword behind its hex digits ("%28union" evaded
        # every boundary-guarded rule), and it false-fires on encoded
        # letters after a keyword ("select%61"). Separator/content
        # classes ([^>&;], [^'%], [^*], [^\r\n], ...) keep raw-text
        # semantics on purpose: encoded separators stay inside one
        # parameter value and must remain crossable.
        allowed = set(range(0x30, 0x3A)) | set(range(0x41, 0x5B)) \
            | set(range(0x61, 0x7B)) | {ord(c) for c in "_.-=&;"}
        member_values = {v for lo, hi in ranges for v in range(lo, hi + 1)}
        if not member_values <= allowed:
            return raw, None, False, False
    # Patterns ship case-insensitive ([NC] / ~*), so [a-z] also denotes
    # A-Z: the encoded form must include both encoded cases (%41 = 'A').
    extra = []
    for lo, hi in ranges:
        for a_lo, a_hi, shift in ((0x61, 0x7A, -0x20), (0x41, 0x5A, 0x20)):
            o_lo, o_hi = max(lo, a_lo), min(hi, a_hi)
            if o_lo <= o_hi:
                extra.append((o_lo + shift, o_hi + shift))
    return raw, ranges + extra, True, negated


def expand_encoded(pattern):
    """Expand literal chars in a raw-target pattern to also match %XX form.

    Letters expand to both encoded cases ((?:a|%61|%41): %61 and %41 are
    different spellings, not a case variant). Digits/_/-/. keep a single
    encoding. Escaped literal punctuation (\\*, \\(, \\/, ...) and
    unescaped literal punctuation (/ & ; = < > : ! ' ` ~ , -) expand to
    (?:char|%XX), except when the registry already lists that %XX as the
    next alternative ((?:=|%3d) stays as-is) and except \\ + , which in
    query-string patterns denotes the '+'-as-space spelling, not a literal
    plus (%2b decodes to '+', a different character). \\d / \\w expand
    to the exact encoded digit/word sets; \\s, \\b, \\S, \\W, \\D
    are left alone (patterns list %09/%0a/... explicitly where needed).
    Positive character classes of alphanumerics/punctuation expand to
    (?:[class]|%<hex-set>); negated word-boundary classes ([^A-Za-z0-9_]
    and kin) expand to decoded-boundary form so encoded punctuation
    ("%28union") still counts as a boundary and encoded letters
    ("select%61") do not; other negated classes keep raw-text semantics
    (see _parse_class). Syntactic characters (groups, alternation, quantifiers,
    anchors, wildcard) are never expanded.
    """
    out = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt == "x" and i + 3 < n and pattern[i + 2] in _HEX and pattern[i + 3] in _HEX:
                code = int(pattern[i + 2:i + 4], 16)
                if 0x20 <= code <= 0x7E and pattern[i + 4:i + 8] != f"|%{code:02x}":
                    out.append(f"(?:\\x{code:02x}|%{code:02x})")
                else:
                    out.append(pattern[i:i + 4])
                i += 4; continue
            if nxt == "d":
                out.append(f"(?:[0-9]|%{_hex_alt(_DIGIT_RANGES)})"); i += 2; continue
            if nxt == "w":
                out.append(f"(?:[A-Za-z0-9_]|%{_hex_alt(_WORD_RANGES)})"); i += 2; continue
            if nxt.isalnum() or nxt == "+":
                # \s \b \S \W \D \A ... and \+ (QS space spelling).
                out.append(pattern[i:i + 2]); i += 2; continue
            # Escaped literal punctuation: \. \* \( \) \/ \- \_ \$ \| \[ ...
            code = ord(nxt)
            if pattern[i + 2:i + 6] == f"|%{code:02x}":
                out.append(pattern[i:i + 2])
            else:
                out.append(f"(?:\\{nxt}|%{code:02x})")
            i += 2; continue
        if ch == "[":
            raw, ranges, ok, negated = _parse_class(pattern, i)
            if ok and negated:
                # Decoded-boundary semantics for [^SET]: a raw char outside
                # SET (and not '%'), or a %XX whose decoded byte is
                # outside SET, or a literal '%' not starting a %XX.
                # Insert % right after [^ (appending before ] would
                # turn a trailing _- into the range _-%).
                raw_branch = raw[:2] + "%" + raw[2:]
                out.append(
                    f"(?:{raw_branch}|%(?!{_hex_alt(ranges)})(?:[0-9a-f]{{2}})?)")
            elif ok:
                out.append(f"(?:{raw}|%{_hex_alt(ranges)})")
            else:
                out.append(raw)
            i += len(raw); continue
        if ch == "%" and i + 2 < n and pattern[i + 1] in _HEX and pattern[i + 2] in _HEX:
            out.append(pattern[i:i + 3]); i += 3; continue
        if ch == "(" and pattern[i + 1:i + 2] == "?":
            if pattern[i + 2:i + 3] == "<" and pattern[i + 3:i + 4] in ("=", "!"):
                # Lookbehind: copy verbatim to its closing paren. Expanding
                # inside would make it variable-length, which PCRE2 and
                # Python re both reject. Registry lookbehinds are single
                # character classes (boundary checks on the raw text).
                j = i + 4
                depth = 1
                while j < n and depth:
                    if pattern[j] == "\\":
                        j += 2; continue
                    if pattern[j] == "[":
                        raw, _ranges, _ok, _neg = _parse_class(pattern, j)
                        j += len(raw); continue
                    if pattern[j] == "(":
                        depth += 1
                    elif pattern[j] == ")":
                        depth -= 1
                    j += 1
                out.append(pattern[i:j]); i = j; continue
            # Group prefix (?: (?= (?! (?i) (?i: ...: copy whole.
            j = i + 2
            if pattern[j:j + 1] in ("=", "!", ":"):
                j += 1
            else:
                while j < n and (pattern[j].isalpha() or pattern[j] == "-"):
                    j += 1
                if pattern[j:j + 1] in (")", ":"):
                    j += 1
            out.append(pattern[i:j]); i = j; continue
        if ch == "{":
            j = pattern.find("}", i)
            if j != -1 and re.fullmatch(r"\{\d*(,\d*)?\}", pattern[i:j + 1]):
                out.append(pattern[i:j + 1]); i = j + 1; continue
        if ch.isascii() and ch.isalpha():
            out.append(f"(?:{ch}|%{ord(ch.lower()):02x}|%{ord(ch.upper()):02x})")
            i += 1; continue
        if ch.isascii() and ch.isdigit():
            out.append(f"(?:{ch}|%{ord(ch):02x})"); i += 1; continue
        if ch in _LITERAL_PUNCT:
            code = ord(ch)
            if pattern[i + 1:i + 5] == f"|%{code:02x}":
                out.append(ch)  # registry already lists the %XX alternative
            else:
                out.append(f"(?:{ch}|%{code:02x})")
            i += 1; continue
        out.append(ch); i += 1
    return "".join(out)


def effective_pattern(rule):
    """The pattern actually shipped/evaluated for a registry rule."""
    pattern = rule.get("pattern", "")
    if rule.get("target") in RAW_TARGETS and rule.get("apache_match") != "rule_pattern":
        return expand_encoded(pattern)
    return pattern


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def load_registry():
    with open(REGISTRY, encoding="utf-8") as fh:
        return json.load(fh, object_pairs_hook=_reject_duplicate_keys)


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
    if not isinstance(rules, list) or not rules:
        errors.append("registry has no rules (refusing to generate a no-op firewall)")
        return errors
    if not any(isinstance(r, dict) and r.get("module") == "core" and r.get("default_enabled") is True
               for r in rules):
        errors.append("registry has no default-enabled core rules")
    seen_target_pattern = set()
    ids = [r.get("id", "") if isinstance(r, dict) else "" for r in rules]
    if len(ids) != len(set(ids)):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        errors.append(f"duplicate rule IDs: {dupes}")
    for rule in rules:
        if not isinstance(rule, dict):
            errors.append(f"rule entry is not an object: {rule!r:.80}")
            continue
        rid = rule.get("id", "<missing>")
        unknown = set(rule) - set(REQUIRED_FIELDS) - {"apache_match"}
        if unknown:
            errors.append(f"{rid}: unknown field(s) {sorted(unknown)} (typo would silently change rendering)")
        if not isinstance(rule.get("default_enabled"), bool):
            errors.append(f"{rid}: default_enabled must be a boolean, got {rule.get('default_enabled')!r}")
        if not isinstance(rule.get("references"), list) or not rule.get("references"):
            errors.append(f"{rid}: references must be a non-empty list")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(rule.get("last_reviewed", ""))):
            errors.append(f"{rid}: last_reviewed must be YYYY-MM-DD, got {rule.get('last_reviewed')!r}")
        for list_field in ("positive_examples", "negative_examples", "false_positive_scenarios"):
            val = rule.get(list_field)
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                errors.append(f"{rid}: {list_field} must be a list of strings")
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
        category = str(rule.get("category", ""))
        if category and not META_TOKEN_RE.fullmatch(category):
            errors.append(f"{rid}: bad category {category!r} (must match [A-Za-z0-9_-]+ for safe env/log emission)")
        for text_field in ("name",):
            if any(ch in str(rule.get(text_field, "")) for ch in "\r\n"):
                errors.append(f"{rid}: {text_field} contains a newline (generated-config injection hazard)")
        pattern = rule.get("pattern", "")
        if not isinstance(pattern, str) or not pattern:
            errors.append(f"{rid}: pattern must be a non-empty string")
            continue
        if len(pattern) > 4096:
            errors.append(f"{rid}: pattern is {len(pattern)} chars (cap 4096; ReDoS/review hazard)")
        if pattern[0] in "!<>=-":
            errors.append(f"{rid}: pattern starts with {pattern[0]!r} (Apache RewriteCond operator, not regex)")
        if re.search(r"(?<!\\)\$[A-Za-z_]", pattern):
            errors.append(f"{rid}: pattern contains $name (Nginx map variable interpolation hazard)")
        if re.search(r"(?<!\\)\$\{|(?<!\\)\$[0-9]|%\{", pattern):
            errors.append(f"{rid}: pattern contains ${{...}}/$<digit>/%{{...}} (Nginx/Apache interpolation or backreference hazard; engines diverge)")
        if re.search(r"\\[1-9]", pattern):
            errors.append(f"{rid}: pattern contains a backreference (\\1-\\9 breaks under mixed percent-encoding and diverges across engines)")
        if "(?P<" in pattern or "(?<" in pattern.replace("(?<=", "").replace("(?<!", ""):
            errors.append(f"{rid}: pattern contains a named capture (collides with generated Nginx variables)")
        if "\\u" in pattern:
            errors.append(f"{rid}: pattern contains \\u escape (PCRE2 does not support it; Apache would 500)")
        key = (rule.get("target"), pattern)
        if key in seen_target_pattern:
            errors.append(f"{rid}: duplicate target+pattern already used by another rule")
        seen_target_pattern.add(key)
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
            # Examples are raw target strings, so validate against the
            # effective (build-expanded) pattern that actually ships.
            rx = re.compile(effective_pattern(rule), re.IGNORECASE | re.ASCII)
        except re.error as exc:
            errors.append(f"{rid}: pattern does not compile under Python re (smoke check): {exc}")
            continue
        for ex in rule.get("positive_examples") if isinstance(rule.get("positive_examples"), list) else []:
            if not rx.search(ex):
                errors.append(f"{rid}: POSITIVE example does not match: {ex[:80]!r}")
        for ex in rule.get("negative_examples") if isinstance(rule.get("negative_examples"), list) else []:
            if rx.search(ex):
                errors.append(f"{rid}: NEGATIVE example unexpectedly matches: {ex[:80]!r}")
        if not rule.get("positive_examples"):
            errors.append(f"{rid}: no positive examples")
        if not rule.get("negative_examples"):
            errors.append(f"{rid}: no negative examples")
    return errors


def render_block(rules, version, optional=False, *, module_title=None, module_notes=None):
    lines = []
    if module_title is None:
        title = "OPTIONAL BOTS MODULE (not included by default)" if optional else "CORE"
    else:
        title = module_title
    lines.append(f"# BEGIN NAAB GATE {version} [{title}]")
    lines.append("# NaaB Gate - Lightweight Web Request Firewall - (c) NaaB Tech")
    lines.append("# Stop malicious requests before they reach your application.")
    if module_notes is not None:
        lines.extend(module_notes)
    elif optional:
        lines.append("# OPTIONAL: User-Agent / Referer based friction rules only.")
        lines.append("# These signals are attacker-controlled and trivially spoofed;")
        lines.append("# they are noise reduction, never a security boundary.")
    lines.append("# Requirements: Apache 2.4, mod_rewrite, .htaccess enabled (AllowOverride).")
    lines.append("# Limitation: this edition inspects URL, query string and selected")
    lines.append("# headers only. It does NOT inspect the request body (POST data).")
    lines.append("# Execution modes (set BEFORE this block via E-flag capture):")
    lines.append("#   blocking (default; unknown values fail safe to blocking):")
    lines.append("#     RewriteRule .* - [E=NAAB_GATE_MODE:blocking]")
    lines.append("#   monitor (detect and set log env vars, do NOT block):")
    lines.append("#     RewriteRule .* - [E=NAAB_GATE_MODE:monitor]")
    lines.append("#   disabled (skip inspection and enforcement):")
    lines.append("#     RewriteRule .* - [E=NAAB_GATE_MODE:disabled]")
    lines.append("#     (legacy off-switch also supported: E=NAAB_GATE_DISABLE:1)")
    lines.append("# Per-rule opt-out (place BEFORE this block), e.g. NG-003 everywhere:")
    lines.append("#   RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]")
    lines.append("# Scoped opt-out (only under /search/):")
    lines.append("#   RewriteCond %{REQUEST_URI} ^/search/ [NC]")
    lines.append("#   RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]")
    lines.append("# NOTE: do not use SetEnv for exclusions or modes. mod_env applies SetEnv")
    lines.append("# at fixup time, after per-directory rewrite has run, so %{ENV:...} checks")
    lines.append("# would see an empty value on the first pass (verified on Apache 2.4.72).")
    lines.append("")
    lines.append("<IfModule mod_rewrite.c>")
    lines.append("RewriteEngine On")
    lines.append("")
    skip_all = len(rules) + 2
    lines.append("# Record disabled decision marker when disabled via mode or legacy flag,")
    lines.append("# and skip ONLY NaaB Gate's own rules + enforcement gates via [S=N]")
    lines.append("# (unlike [L], [S=N] preserves downstream WordPress/app rewrites).")
    lines.append("# Also honor REDIRECT_* variants preserved across internal redirects")
    lines.append("# (e.g. WordPress/Laravel front-controller rewrites to index.php).")
    lines.append("RewriteCond %{ENV:NAAB_GATE_DISABLE} ^1$ [OR]")
    lines.append("RewriteCond %{ENV:REDIRECT_NAAB_GATE_DISABLE} ^1$ [OR]")
    lines.append("RewriteCond %{ENV:NAAB_GATE_MODE} ^disabled$ [NC,OR]")
    lines.append("RewriteCond %{ENV:REDIRECT_NAAB_GATE_MODE} ^disabled$ [NC]")
    lines.append(f"RewriteRule .* - [E=NAAB_GATE_DECISION:disabled,E=NAAB_GATE_MODE:disabled,S={skip_all}]")
    for idx, rule in enumerate(rules):
        lines.append("")
        lines.append(f"# {rule['id']} {rule['name']} [{rule['severity']}/{rule['confidence']}]")
        lines.append(f"RewriteCond %{{ENV:{rule['exclusion_env']}}} !^1$")
        lines.append(f"RewriteCond %{{ENV:REDIRECT_{rule['exclusion_env']}}} !^1$")
        lines.append("RewriteCond %{ENV:NAAB_GATE_RULE} ^$")
        env_flags = (
            f"E=NAAB_GATE_RULE:{rule['id']},"
            f"E=NAAB_GATE_SEVERITY:{rule['severity']},"
            f"E=NAAB_GATE_CONFIDENCE:{rule['confidence']},"
            f"E=NAAB_GATE_CATEGORY:{rule['category']}"
        )
        rem = len(rules) - idx - 1
        skip_rest = f",S={rem}" if rem > 0 else ""
        if rule.get("apache_match") == "rule_pattern":
            # Pattern matches the per-directory local path (no leading slash,
            # no query string) — see NG-027 rationale in the registry.
            # [NC] is required for parity with RewriteCond [NC] and Nginx ~*.
            lines.append(f"RewriteRule {effective_pattern(rule)} - [NC,{env_flags}{skip_rest}]")
        else:
            lines.append(f"RewriteCond %{{{rule['target']}}} {effective_pattern(rule)} [NC]")
            lines.append(f"RewriteRule .* - [{env_flags}{skip_rest}]")
    lines.append("")
    lines.append("# Enforce decision for the first matched rule.")
    lines.append("# Monitor mode sets decision=would_block and lets the request proceed;")
    lines.append("# blocking mode (default, including unset/unknown values) returns HTTP 403.")
    lines.append("RewriteCond %{ENV:NAAB_GATE_RULE} !^$")
    lines.append("RewriteCond %{ENV:NAAB_GATE_MODE} ^monitor$ [NC,OR]")
    lines.append("RewriteCond %{ENV:REDIRECT_NAAB_GATE_MODE} ^monitor$ [NC]")
    lines.append("RewriteRule .* - [E=NAAB_GATE_DECISION:would_block,E=NAAB_GATE_MODE:monitor]")
    lines.append("")
    lines.append("RewriteCond %{ENV:NAAB_GATE_RULE} !^$")
    lines.append("RewriteCond %{ENV:NAAB_GATE_MODE} !^monitor$ [NC]")
    lines.append("RewriteCond %{ENV:REDIRECT_NAAB_GATE_MODE} !^monitor$ [NC]")
    lines.append("RewriteRule .* - [F,E=NAAB_GATE_DECISION:blocked,E=NAAB_GATE_MODE:blocking]")
    lines.append("")
    lines.append("</IfModule>")
    lines.append("")
    lines.append(f"# END NAAB GATE {version}")
    return "\n".join(lines) + "\n"


# Registry target -> nginx variable. REQUEST_URI maps to $uri (decoded,
# normalized path only) to match Apache %{REQUEST_URI} semantics: mapping it
# to raw $request_uri let encoded spellings (/%2eenv) bypass the
# sensitive-file rules while $uri was served, and fired those rules on
# query-string values Apache never sees. THE_REQUEST stays raw
# $request_uri (path+query, no method/protocol on Nginx).
NGINX_TARGET_VARS = {
    "QUERY_STRING": "$args",
    "REQUEST_URI": "$uri",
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


def _nginx_excl_var(rule):
    return "$naab_excl_" + rule["id"].replace("-", "").lower()


def render_nginx_mode_default(version):
    lines = [
        f"# BEGIN NAAB GATE {version} [NGINX MODE DEFAULT]",
        "# Include in http {} context. Override globally or per-vhost by replacing",
        "# this include with your own map $server_name $naab_mode { ... } file.",
        "# Keyed on $server_name (config-controlled), NOT $host (attacker-",
        "# controlled Host header), so a spoofed Host cannot select monitor/",
        "# disabled mode on a default_server / wildcard vhost.",
        "# Supported values: blocking (default) | monitor | disabled.",
        "# Any unknown or empty value fails safe to blocking.",
        "# $server_name is the FIRST server_name of the matched vhost only",
        "# (wildcard-first vhosts key on the literal *.example.org, a",
        "# catch-all on _); add map entries for that first name per vhost.",
        "",
        "map $server_name $naab_mode {",
        '    default "blocking";',
        "}",
        "",
        f"# END NAAB GATE {version}",
    ]
    return "\n".join(lines) + "\n"



# Nginx refuses config parameters longer than ~4 KB ("too long parameter"),
# and a map regex is one quoted parameter. Effective patterns above the
# limit are split into several maps whose OR is the original pattern:
# top-level alternation branches are chunked, and when a single branch is
# still too long, a non-quantified alternation group inside it is split
# into branch subsets (prefix + subset + suffix variants). Quantified or
# lookaround groups are never split (that would change semantics).
NGINX_MAP_PATTERN_LIMIT = 3360


def _split_top_level(pattern):
    """Split a pattern at depth-0 '|' (unwrapping one outer (?:...) )."""
    body = pattern
    if body.startswith("(?:") and body.endswith(")"):
        depth = 0
        wraps = True
        i = 0
        while i < len(body):
            ch = body[i]
            if ch == "\\":
                i += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(body) - 1:
                    wraps = False
                    break
            i += 1
        if wraps:
            body = body[3:-1]
    parts, depth, cur, i, in_class = [], 0, "", 0, False
    while i < len(body):
        ch = body[i]
        if ch == "\\":
            cur += body[i:i + 2]
            i += 2
            continue
        if in_class:
            cur += ch
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "|" and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur)
    return parts


def _alternation_groups(pattern):
    """Yield (start, end, branches) for non-quantified (?:a|b|...) groups
    that are not inside a lookaround. end is just past the closing ')'."""
    stack = []  # (start, kind, branch_starts, in_lookaround)
    i, in_class = 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            kind = "capture"
            if pattern.startswith("(?:", i):
                kind = "noncapture"
            elif pattern.startswith("(?=", i) or pattern.startswith("(?!", i) \
                    or pattern.startswith("(?<=", i) or pattern.startswith("(?<!", i):
                kind = "lookaround"
            in_la = kind == "lookaround" or bool(stack and stack[-1][3])
            stack.append([i, kind, [i], in_la])
            i += 1
            continue
        if ch == "|" and stack:
            stack[-1][2].append(i)
            i += 1
            continue
        if ch == ")" and stack:
            start, kind, bars, in_la = stack.pop()
            following = pattern[i + 1:i + 2]
            if (kind == "noncapture" and not in_la and len(bars) > 1
                    and following not in ("?", "*", "+", "{")):
                inner = pattern[start + 3:i]
                branches = _split_top_level(inner)
                if len(branches) > 1:
                    yield start, i + 1, branches
            i += 1
            continue
        i += 1


def split_pattern_for_nginx(pattern, limit=NGINX_MAP_PATTERN_LIMIT):
    """Return patterns whose OR equals `pattern`, each <= limit chars
    (best effort: a pattern with no splittable alternation is returned
    as-is and nginx -t will judge it)."""
    if len(pattern) <= limit:
        return [pattern]
    branches = _split_top_level(pattern)
    if len(branches) > 1:
        chunks, cur = [], ""
        for branch in branches:
            piece = branch if not cur else cur + "|" + branch
            if len(piece) + 4 <= limit or not cur:
                cur = piece
            else:
                chunks.append(cur)
                cur = branch
        if cur:
            chunks.append(cur)
        out = []
        for chunk in chunks:
            wrapped = chunk if chunk == pattern else f"(?:{chunk})"
            out.extend(split_pattern_for_nginx(wrapped, limit))
        return out
    # Single branch: split the alternation group that most reduces the
    # longest variant.
    best = None
    for start, end, group_branches in _alternation_groups(pattern):
        if len(group_branches) < 2:
            continue
        half = len(group_branches) // 2
        variants = []
        for subset in (group_branches[:half], group_branches[half:]):
            variants.append(pattern[:start] + "(?:"
                            + "|".join(subset) + ")" + pattern[end:])
        score = max(len(v) for v in variants)
        if best is None or score < best[0]:
            best = (score, variants)
    if best is None or best[0] >= len(pattern):
        return [pattern]
    out = []
    for variant in best[1]:
        out.extend(split_pattern_for_nginx(variant, limit))
    return out


def render_nginx_maps(rules, version, optional=False, *, module_title=None, module_notes=None):
    if module_title is None:
        title = "OPTIONAL BOTS MODULE (not included by default)" if optional else "CORE"
    else:
        title = module_title
    lines = [
        f"# BEGIN NAAB GATE {version} [NGINX MAPS: {title}]",
        "# NaaB Gate - Lightweight Web Request Firewall - (c) NaaB Tech",
        *(module_notes if module_notes is not None else ()),
        "# Include in the http {} context. Generated from rules/registry/rules.json;",
        "# do not edit by hand (re-run python scripts/build.py).",
        "# Each map yields the rule ID when its pattern matches, else empty.",
        "",
    ]
    for rule in rules:
        lines.append(f"# {rule['id']} {rule['name']} [{rule['severity']}/{rule['confidence']}]")
        parts = split_pattern_for_nginx(effective_pattern(rule))
        if len(parts) == 1:
            lines.append(f"map {_nginx_var(rule)} {_nginx_id_var(rule)} {{")
            lines.append(f'    "~*{parts[0]}" "{rule["id"]}";')
            lines.append('    default "";')
            lines.append("}")
        else:
            # Pattern exceeds the nginx config-parameter limit: split
            # into sub-maps and OR them through a combiner map.
            sub_vars = []
            for idx, part in enumerate(parts):
                sub_var = f"{_nginx_id_var(rule)}_{idx}"
                sub_vars.append(sub_var)
                lines.append(f"map {_nginx_var(rule)} {sub_var} {{")
                lines.append(f'    "~*{part}" "{rule["id"]}";')
                lines.append('    default "";')
                lines.append("}")
            lines.append(f'map "{"".join(sub_vars)}" {_nginx_id_var(rule)} {{')
            lines.append(f'    "~{rule["id"]}" "{rule["id"]}";')
            lines.append('    default "";')
            lines.append("}")
        lines.append("")
    lines.append(f"# END NAAB GATE {version}")
    return "\n".join(lines) + "\n"


def render_nginx_server(
    rules, version, optional=False, *, module_title=None, module_notes=None, requires_http=None
):
    if module_title is None:
        title = "OPTIONAL BOTS MODULE (not included by default)" if optional else "CORE"
    else:
        title = module_title
    if requires_http is None:
        requires_lines = [
            "# Requires in http {}: naab-gate-mode.conf, naab-gate-maps.conf,",
            "# and naab-gate-exclusions-maps.conf.",
        ]
    else:
        requires_lines = [
            f"# Requires in http {{}}: {', '.join(requires_http[:-1])},",
            f"# and {requires_http[-1]}.",
        ]
    lines = [
        f"# BEGIN NAAB GATE {version} [NGINX SERVER: {title}]",
        *(module_notes if module_notes is not None else ()),
        "# Include inside server {} (evaluated in rewrite phase, before locations).",
        *requires_lines,
        "# Do NOT comment out generated rules to exclude them; edit",
        "# config/nginx/exclusions.json and re-run python scripts/build.py.",
        "# Log structured events with dist/nginx/naab-gate-logging.conf (docs/en/nginx.md).",
        "",
    ]
    if not optional:
        lines += [
            "# Initialize per-request metadata variables.",
            'set $naab_rule "";',
            'set $naab_severity "";',
            'set $naab_confidence "";',
            'set $naab_category "";',
            'set $naab_decision "";',
            'set $naab_log "";',
            'set $naab_effective_mode "blocking";',
            'if ($naab_mode ~* "^disabled$") { set $naab_effective_mode "disabled"; }',
            'if ($naab_mode ~* "^monitor$") { set $naab_effective_mode "monitor"; }',
            'set $naab_skip "";',
            'if ($naab_effective_mode = "disabled") { set $naab_skip "1"; set $naab_decision "disabled"; }',
            "",
        ]
    for rule in rules:
        rid = rule["id"]
        id_var = _nginx_id_var(rule)
        excl_var = _nginx_excl_var(rule)
        lines.append(f"# {rid} ({_nginx_var(rule)})")
        lines.append(f'set $naab_hit "$naab_skip$naab_rule{excl_var}{id_var}";')
        lines.append(f'if ($naab_hit = "{rid}") {{')
        lines.append(f'    set $naab_rule "{rid}";')
        lines.append(f'    set $naab_severity "{rule["severity"]}";')
        lines.append(f'    set $naab_confidence "{rule["confidence"]}";')
        lines.append(f'    set $naab_category "{rule["category"]}";')
        lines.append("}")
        lines.append("")
    lines += [
        "# Enforce decision for the first matched rule.",
        "# Monitor mode sets decision=would_block and lets the request proceed;",
        "# blocking mode (default, including unknown values) returns HTTP 403.",
        'set $naab_enforce "$naab_effective_mode:$naab_rule";',
        'if ($naab_enforce ~ "^monitor:NG-") {',
        '    set $naab_decision "would_block";',
        '    set $naab_log "1";',
        "}",
        'if ($naab_enforce ~ "^blocking:NG-") {',
        '    set $naab_decision "blocked";',
        '    set $naab_log "1";',
        "    return 403;",
        "}",
        "",
        f"# END NAAB GATE {version}",
    ]
    return "\n".join(lines) + "\n"


COMPANIONS = [
    ("rules/apache/hardening.htaccess", DIST / "hardening.htaccess.optional"),
    ("rules/apache/logging.conf", DIST / "naab-gate-logging.conf"),
    ("rules/profiles/wordpress.htaccess", DIST / "wordpress.htaccess.optional"),
    ("rules/nginx/hardening.conf", NGINX_DIR / "naab-gate-hardening.conf"),
    ("rules/nginx/logging.conf", NGINX_DIR / "naab-gate-logging.conf"),
]


def companion_sources(root=ROOT):
    return [(root / src, dst) for src, dst in COMPANIONS]


def missing_companions(root=ROOT):
    return [str(src) for src, _dst in companion_sources(root) if not src.exists()]


def _write_atomic(path, content):
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".naabgate-build-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        # mkstemp creates 0600; generated configs must stay web-server readable.
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate the NaaB Gate registry and generate dist/ files",
        allow_abbrev=False)
    parser.add_argument("--check", action="store_true",
                        help="validate only; fail if generated files differ from disk")
    args = parser.parse_args(argv)
    check_only = args.check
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
    cookie = [r for r in rules if r["module"] == "cookie"]

    if not NGINX_EXCLUSIONS_CONFIG.exists():
        print(f"BUILD FAILED: missing Nginx exclusions config: {NGINX_EXCLUSIONS_CONFIG}")
        return 1
    try:
        excl_data = nginx_exclusions.load_json(NGINX_EXCLUSIONS_CONFIG)
    except nginx_exclusions.ExclusionError as exc:
        print(f"BUILD FAILED: {exc}")
        return 1
    excl_errors = nginx_exclusions.validate_exclusions(excl_data, {r["id"] for r in rules})
    for warning in nginx_exclusions.exclusion_warnings(excl_data):
        print(f"WARNING: {warning}", file=sys.stderr)
    if excl_errors:
        print("NGINX EXCLUSIONS VALIDATION FAILED:")
        for e in excl_errors:
            print(" -", e)
        return 1

    cookie_title = "OPTIONAL LIMITED COOKIE MODULE (not included by default)"
    cookie_notes = [
        "# OPTIONAL: Limited Cookie-header inspection rules only.",
        "# Inspects raw HTTP Cookie header values for high-signal attack shapes;",
        "# keep disabled unless tested against your site's real cookies.",
    ]
    outputs = {
        DIST / ".htaccess": render_block(core, version, optional=False),
        DIST / "bots.htaccess.optional": render_block(bots, version, optional=True),
        DIST / "cookie.htaccess.optional": render_block(
            cookie, version, optional=True, module_title=cookie_title, module_notes=cookie_notes
        ),
        NGINX_DIR / "naab-gate-mode.conf": render_nginx_mode_default(version),
        NGINX_DIR / "naab-gate-maps.conf": render_nginx_maps(core, version, optional=False),
        NGINX_DIR / "naab-gate-exclusions-maps.conf": nginx_exclusions.render_exclusions_maps(
            rules, excl_data, version),
        NGINX_DIR / "naab-gate-server.conf": render_nginx_server(core, version, optional=False),
        NGINX_DIR / "naab-gate-bots-maps.conf": render_nginx_maps(bots, version, optional=True),
        NGINX_DIR / "naab-gate-bots-server.conf": render_nginx_server(
            bots,
            version,
            optional=True,
            requires_http=(
                "naab-gate-mode.conf",
                "naab-gate-maps.conf",
                "naab-gate-bots-maps.conf",
                "naab-gate-exclusions-maps.conf",
            ),
        ),
        NGINX_DIR / "naab-gate-cookie-maps.conf": render_nginx_maps(
            cookie, version, optional=True, module_title=cookie_title, module_notes=cookie_notes
        ),
        NGINX_DIR / "naab-gate-cookie-server.conf": render_nginx_server(
            cookie,
            version,
            optional=True,
            module_title=cookie_title,
            module_notes=cookie_notes,
            requires_http=(
                "naab-gate-mode.conf",
                "naab-gate-maps.conf",
                "naab-gate-cookie-maps.conf",
                "naab-gate-exclusions-maps.conf",
            ),
        ),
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

    if not check_only:
        DIST.mkdir(parents=True, exist_ok=True)
        NGINX_DIR.mkdir(parents=True, exist_ok=True)
    changed = []
    for path, content in outputs.items():
        # LF line endings for Apache/Nginx portability on Linux shared hosting.
        content = content.replace("\r\n", "\n")
        if check_only:
            current = path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.exists() else None
            if current != content:
                changed.append(str(path))
        else:
            if not path.exists() or path.read_text(encoding="utf-8").replace("\r\n", "\n") != content:
                changed.append(str(path))
            path.parent.mkdir(parents=True, exist_ok=True)
            _write_atomic(path, content)
    if check_only and changed:
        print("--check FAILED: generated files out of date:")
        for c in changed:
            print(" -", c)
        print("Run: python scripts/build.py")
        return 1
    print(f"OK: {len(rules)} rules validated ({len(core)} core enabled, {len(bots)} optional bots, {len(cookie)} optional cookie, "
          f"{len(excl_data['exclusions'])} Nginx exclusions).")
    print("Generated:", ", ".join(p.name for p in outputs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
