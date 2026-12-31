#!/usr/bin/env python3
"""Regex safety & engine-compatibility audit for NaaB Gate rules.

Checks every rule in rules/registry/rules.json for:
  - Catastrophic backtracking / ReDoS latency against tailored adversarial inputs
    up to 8 KB (hard budget per match).
  - Config-token hazards (spaces, tabs, '#', quotes, newlines, trailing '\\').
  - Bare '\\\\' backslash hazards (Apache tokenization breaks them; use '\\x5c').
  - Python re vs PCRE portability warnings (e.g. inline flags, variable-length
    lookbehinds, named groups).

Usage: python tests/security/check_regex_safety.py [--budget-ms 50]
"""
import argparse
import json
import math
import pathlib
import re
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
sys.path.insert(0, str(ROOT / "scripts"))
import build as build_mod  # noqa: E402  (effective_pattern: shipped form)

ADVERSARIAL_INPUTS = [
    ("rep_backup", "/backup" * 1000 + "x"),
    ("rep_dump", "/" + "dump" * 1500 + "x"),
    ("rep_database", "/" + "database" * 900 + "x"),
    ("rep_a_zip", "/" + "a" * 8000 + ".zip"),
    ("rep_backup_slashes", "/" + "backup/" * 1000 + "x"),
    ("rep_env_dots", "/.env" + ".a" * 3000 + "!"),
    ("rep_env_words", "/.env" + ".abcd" * 1500 + "!"),
    ("rep_env_qs", "a=" + ".env" + ".a" * 3000 + "!"),
    ("rep_wp_cfg", "/wp-config.php." + "a" * 6000 + "!"),
    ("rep_lt_multi", "<a " * 2500),
    ("rep_lt_on", "<" + "a" * 80 + "on" * 40 + " " * 100 + "!"),
    ("rep_or_spaces", "or " + " " * 4000 + "x"),
    ("rep_or_pct20", "or" + "%20" * 2000 + "x"),
    ("rep_or_quotes", "or " + "'" * 1000 + "a" * 1000 + "!"),
    ("rep_or_pct27", "or " + "%27" * 500 + "a" * 1000 + "!"),
    ("rep_or_eq", "or '" + "a" * 2000 + "=" + " " * 1000 + "!"),
    ("rep_union_pct20", "union" + "%20" * 1500 + "all" + "%20" * 1000 + "x"),
    ("rep_waitfor_pct20", "waitfor" + "%20" * 2500 + "x"),
    ("rep_into_pct20", "into" + "%20" * 2500 + "x"),
    ("rep_script_ws", "<script" + " " * 6000 + "!"),
    ("rep_js_pct20", "javascript" + "%20" * 2500 + "!"),
    ("rep_sql_dots", "." + "sql." * 2000 + "!"),
    ("rep_dots", "." * 8000),
    ("rep_A_8192", "A" * 8192),
    ("rep_A_8191", "A" * 8191),
    ("rep_unicode", "\u0633\u0644\u0627\u0645" * 1000),
    ("rep_union_comment", "union/*" + "a*" * 2000 + "x"),
    ("rep_union_linecomment", "union-- x" + "%20a" * 1000 + "select"),
    ("rep_or_comment", "or/*" + "a" * 4000 + "1=1"),
    ("rep_handler_pad", "<svg " + "a=b " * 1000 + "onload=x>"),
    ("rep_js_tabs", "j" + "%09" * 1000 + "avascript:alert(1)"),
]


def check_rule(rule, budget_ms=50.0):
    issues = []
    rid = rule["id"]
    pat = rule["pattern"]

    if " " in pat or "\t" in pat:
        issues.append(f"{rid}: literal space or tab in pattern")
    if "#" in pat:
        issues.append(f"{rid}: literal '#' in pattern")
    if any(ch in pat for ch in '\r\n"'):
        issues.append(f"{rid}: newline/quote in pattern")
    if pat.endswith("\\"):
        issues.append(f"{rid}: trailing backslash in pattern")
    if "\\\\" in pat:
        issues.append(f"{rid}: bare escaped backslash '\\\\' (use '\\x5c' for Apache safety)")
    # Fixed-width lookbehinds are fine in PCRE2/Python: a single class
    # (?<![A-Za-z0-9]) or a literal string (?<!image/png). Anything with
    # quantifiers/alternation inside is a portability hazard.
    for lb in re.findall(r"\(\?<[=!][^)]*\)", pat):
        if not (re.fullmatch(r"\(\?<[=!]\[[^\]]+\]\)", lb)
                or re.fullmatch(r"\(\?<[=!][A-Za-z0-9/._-]+\)", lb)):
            issues.append(f"{rid}: non-trivial lookbehind {lb!r} (verify PCRE/PCRE2 fixed-width rules)")
    if "(?P<" in pat:
        issues.append(f"{rid}: Python-only named group (?P<...>)")
    if "\\u" in pat:
        issues.append(f"{rid}: \\u escape (PCRE2 does not support it)")
    if "(?i" in pat or "(?s" in pat or "(?m" in pat or "(?x" in pat:
        issues.append(f"{rid}: inline flag group (use [NC] / ~* instead)")
    if "++" in pat or "*+" in pat or "(?>" in pat:
        issues.append(f"{rid}: possessive quantifier / atomic group (PCRE-only, Python re differs)")
    if "[:" in pat:
        issues.append(f"{rid}: POSIX character class (Python re semantics differ)")

    try:
        rx = re.compile(build_mod.effective_pattern(rule), re.IGNORECASE | re.ASCII)
    except re.error as exc:
        issues.append(f"{rid}: failed to compile: {exc}")
        return issues, 0.0, ""

    worst_ms = 0.0
    worst_label = ""
    for label, sample in ADVERSARIAL_INPUTS:
        t0 = time.perf_counter()
        rx.search(sample)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if dt_ms > worst_ms:
            worst_ms = dt_ms
            worst_label = label
        if dt_ms > budget_ms:
            # Single-shot wall clock flakes under CPU contention (observed:
            # 6 rules simultaneously "slow" during a scheduler stall).
            # Re-measure best-of-5; a real ReDoS pattern stays slow.
            best = dt_ms
            for _ in range(5):
                t0 = time.perf_counter()
                rx.search(sample)
                best = min(best, (time.perf_counter() - t0) * 1000.0)
            dt_ms = best
        if dt_ms > budget_ms:
            issues.append(
                f"{rid}: ReDoS/latency budget exceeded on {label} "
                f"({dt_ms:.2f} ms > {budget_ms:.2f} ms)")
    return issues, worst_ms, worst_label


def main(argv=None):
    parser = argparse.ArgumentParser(description="NaaB Gate regex safety checker", allow_abbrev=False)
    parser.add_argument("--budget-ms", type=float, default=50.0)
    args = parser.parse_args(argv)
    if not math.isfinite(args.budget_ms) or args.budget_ms <= 0:
        parser.error("--budget-ms must be a finite number > 0")

    data = json.loads(REGISTRY.read_text(encoding="utf-8"))
    if not data.get("rules"):
        print("ISSUES:\n - registry has no rules (refusing to pass an empty ruleset)")
        return 1
    all_issues = []
    global_worst = (0.0, "", "")
    for rule in data["rules"]:
        issues, worst_ms, worst_label = check_rule(rule, args.budget_ms)
        all_issues.extend(issues)
        if worst_ms > global_worst[0]:
            global_worst = (worst_ms, rule["id"], worst_label)

    print(
        f"Checked {len(data['rules'])} rules x {len(ADVERSARIAL_INPUTS)} adversarial inputs "
        f"(budget {args.budget_ms:.1f} ms). "
        f"Worst: {global_worst[1]} on {global_worst[2]} ({global_worst[0]:.2f} ms).")
    if all_issues:
        print("ISSUES:")
        for issue in all_issues:
            print(" -", issue)
        return 1
    print("OK: all patterns passed safety and portability checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
