#!/usr/bin/env python3
"""Validate relative links in Markdown documentation.

Walks all *.md files (excluding .git and build outputs) and extracts:
inline [text](target) links (titled and angle-bracket forms, balanced
parentheses in targets), reference links ([text][ref] + [ref]: target),
shortcut reference links, HTML <a href>/<img src>, and <target.md>
autolinks. Fenced code blocks (``` and ~~~) and inline code spans are
ignored. External schemes (http/https/mailto/tel/ftp/data) are skipped;
relative targets must exist on disk (case-sensitively, even on Windows)
and #anchors must match a heading in the target file.

Usage: python scripts/check_links.py
"""
import argparse
import os
import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "dist-release", "__pycache__"}
SKIP_SCHEMES = ("http://", "https://", "mailto:", "tel:", "ftp://", "data:", "javascript:")


def _strip_code_fences(text):
    """Remove fenced code block contents (``` or ~~~) so example syntax
    is not parsed as links. An unclosed fence hides only its own block
    start line, not the rest of the file, when a later fence of the other
    kind appears; a truly unclosed fence is treated as code to EOF
    (matching Markdown rendering)."""
    out = []
    fence = None
    for line in text.splitlines():
        stripped = line.lstrip()
        marker = None
        for cand in ("```", "~~~"):
            if stripped.startswith(cand):
                marker = cand
                break
        if marker:
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is None:
            out.append(line)
    return "\n".join(out)


def _strip_inline_code(text):
    return re.sub(r"`[^`\n]*`", "", text)


def _inline_targets(text):
    """[text](target) with balanced parentheses inside the target."""
    targets = []
    i = 0
    while True:
        j = text.find("](", i)
        if j == -1:
            return targets
        depth = 1
        k = j + 2
        while k < len(text) and depth:
            if text[k] == "(":
                depth += 1
            elif text[k] == ")":
                depth -= 1
            k += 1
        raw = text[j + 2:k - 1].strip() if depth == 0 else ""
        i = k
        if not raw:
            continue
        if raw.startswith("<"):
            end = raw.find(">")
            target = raw[1:end] if end > 0 else raw.strip("<>")
        else:
            # Unquoted target ends at whitespace (title follows); a target
            # containing spaces must use the <...> form.
            target = raw.split()[0] if raw.split() else ""
        if target:
            targets.append(target)


def extract_targets(text):
    """Return normalized link targets from Markdown text."""
    cleaned = _strip_inline_code(_strip_code_fences(text))
    targets = _inline_targets(cleaned)
    # Reference definitions: [ref]: target "title"
    ref_defs = {}
    for m in re.finditer(r"^\[([^\]]+)\]:\s*(<[^>]+>|\S+)", cleaned, re.MULTILINE):
        ref_defs[m.group(1).strip().lower()] = m.group(2).strip("<>")
    # Definitions are checked even when unused: a stale unused def is
    # still a broken promise in the rendered source.
    targets.extend(ref_defs.values())
    # Reference usages [text][ref] and shortcut [ref] (only when defined).
    for m in re.finditer(r"\[([^\]]+)\]\[([^\]]*)\]", cleaned):
        ref = (m.group(2) or m.group(1)).strip().lower()
        if ref in ref_defs:
            targets.append(ref_defs[ref])
    for m in re.finditer(r"(?<![\[\]\\])\[([^\]\[\n]+)\](?![\[(])", cleaned):
        ref = m.group(1).strip().lower()
        if ref in ref_defs and not cleaned[m.end():m.end() + 1] == ":":
            targets.append(ref_defs[ref])
    # HTML links/images.
    for m in re.finditer(r"<(?:a|img)\b[^>]*?(?:href|src)\s*=\s*[\"\']([^\"\']+)[\"\']",
                         cleaned, re.IGNORECASE):
        targets.append(m.group(1))
    # Autolinks <path/to/file.md> (not <https://...> handled by scheme skip).
    for m in re.finditer(r"<([A-Za-z0-9_./\-]+\.(?:md|png|jpg|jpeg|gif|svg|txt|json|yml|yaml))>",
                         cleaned):
        targets.append(m.group(1))
    # Dedupe preserving order (autolink form also matches <target> inline links).
    return list(dict.fromkeys(targets))


def _slugify(heading):
    slug = heading.strip().lower()
    slug = re.sub(r"[^\w\- ]", "", slug, flags=re.UNICODE)
    return slug.replace(" ", "-")


_heading_cache = {}


def _anchors_for(path):
    if path not in _heading_cache:
        anchors = set()
        counts = {}
        try:
            # Fenced code is not rendered: a "# heading" inside a fence
            # is not an anchor. Setext (===/---) and HTML id/name are.
            lines = _strip_code_fences(
                path.read_text(encoding="utf-8", errors="replace")).splitlines()
            for i, line in enumerate(lines):
                heading = None
                m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
                if m:
                    heading = m.group(1)
                elif line.strip() and i + 1 < len(lines) and \
                        re.match(r"^(=+|-+)\s*$", lines[i + 1]):
                    heading = line
                if heading is not None:
                    slug = _slugify(re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading))
                    seen = counts.get(slug, 0)
                    counts[slug] = seen + 1
                    anchors.add(slug if seen == 0 else f"{slug}-{seen}")
                for m in re.finditer(
                        r"<[^>]+\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", line):
                    anchors.add(m.group(1).lower())
        except OSError:
            pass
        _heading_cache[path] = anchors
    return _heading_cache[path]


def _exists_case_sensitive(path):
    """os.path.exists is case-insensitive on Windows; links must match the
    exact case or they break on GitHub/Linux."""
    try:
        parts = path.resolve().parts
    except OSError:
        return False
    cur = pathlib.Path(parts[0])
    for part in parts[1:]:
        try:
            entries = os.listdir(cur)
        except OSError:
            return False
        if part not in entries:
            return False
        cur = cur / part
    return cur.exists()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate relative Markdown links",
                                     allow_abbrev=False)
    parser.parse_args(argv)
    broken = []
    checked = 0
    for md in sorted(ROOT.rglob("*.md")):
        rel_parts = md.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        for target in extract_targets(text):
            if target.startswith(SKIP_SCHEMES):
                continue
            path_part, _, anchor = target.partition("#")
            rel = urllib.parse.unquote(path_part.split("?")[0])
            if not rel and not anchor:
                continue
            checked += 1
            dest = (ROOT / rel.lstrip("/")) if rel.startswith("/") else (md.parent / rel)
            if rel:
                try:
                    dest.resolve().relative_to(ROOT.resolve())
                except ValueError:
                    broken.append(f"{md.relative_to(ROOT)} -> {target} (escapes repository)")
                    continue
            if rel and not _exists_case_sensitive(dest):
                broken.append(f"{md.relative_to(ROOT)} -> {target}")
                continue
            if anchor:
                anchor_file = dest if rel else md
                if anchor_file.suffix == ".md" and \
                        urllib.parse.unquote(anchor).lower() not in _anchors_for(anchor_file):
                    broken.append(f"{md.relative_to(ROOT)} -> {target} (missing anchor)")
    print(f"checked {checked} relative links; broken: {len(broken)}")
    for b in broken:
        print("BROKEN:", b)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
