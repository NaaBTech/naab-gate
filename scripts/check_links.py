#!/usr/bin/env python3
"""Validate relative links in Markdown documentation.

Walks all *.md files (excluding .git and build outputs), extracts
[text](target) links (including titled links `[text](target "title")` and
angle-bracket targets `[text](<target>)`), skips external/mailto/anchor-only
targets, and fails if any relative target does not exist on disk.

Usage: python scripts/check_links.py
"""
import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "dist-release", "__pycache__"}


def _strip_code_fences(text):
    """Remove fenced code block contents so example syntax is not parsed as links."""
    out = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def extract_targets(text):
    """Return normalized link targets from Markdown text."""
    targets = []
    for raw in re.findall(r"\]\(([^)]+)\)", _strip_code_fences(text)):
        raw = raw.strip()
        if raw.startswith("<"):
            end = raw.find(">")
            target = raw[1:end] if end > 0 else raw.strip("<>")
        else:
            target = raw.split()[0] if raw.split() else ""
        if target:
            targets.append(target)
    return targets


def main():
    broken = []
    checked = 0
    for md in sorted(ROOT.rglob("*.md")):
        if any(part in SKIP_DIRS for part in md.relative_to(ROOT).parts):
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        for target in extract_targets(text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            rel = urllib.parse.unquote(target.split("#")[0])
            if not rel:
                continue
            checked += 1
            if not (md.parent / rel).exists():
                broken.append(f"{md.relative_to(ROOT)} -> {target}")
    print(f"checked {checked} relative links; broken: {len(broken)}")
    for b in broken:
        print("BROKEN:", b)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
