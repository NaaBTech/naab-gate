#!/usr/bin/env python3
"""Safe NaaB Gate block installer for an existing .htaccess file.

Principles:
  - Never overwrites the whole file: inserts/removes only the marked
    NaaB Gate block; unrelated content is preserved. An install/remove
    round-trip restores existing LF/CRLF files byte-for-byte.
  - Dry-run by default: `install` without --yes only prints the plan.
  - A timestamped backup copy is created before any modification.
  - Duplicate installation is refused.
  - Original line endings (CRLF vs LF) are preserved. A file mixing LF,
    CRLF, or lone CR endings is refused fail-closed (normalizing it would
    rewrite lines outside the block and break the byte-exact round-trip).
  - A leading UTF-8 BOM is refused (fail closed): Apache itself rejects
    BOM-prefixed .htaccess files with HTTP 500 ("Invalid command"), so
    preserving the BOM cannot produce a working configuration. Remove the
    BOM in an editor and re-run; no file is modified and no backup is
    created on refusal.
  - Block boundaries are parsed by a marker state machine (core / bots /
    hardening / wordpress kinds, exact version-matched END lines).
    Malformed, duplicate, nested, orphan, or unterminated NAAB GATE
    markers of any kind are refused — optional-module markers (e.g.
    `# END NAAB GATE HARDENING`) are never mistaken for the core terminator.
    Generated machine markers use the uppercase NAAB GATE spelling
    (matching the BEGIN/END grammar; the display name elsewhere is
    NaaB Gate). Blocks written with any other marker spelling are
    near-match candidates and are refused fail-closed.

Usage:
  python scripts/install.py install --target /path/to/.htaccess [--yes]
  python scripts/install.py remove  --target /path/to/.htaccess [--yes]
  python scripts/install.py status  --target /path/to/.htaccess
"""
import argparse
import datetime
import os
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE_BLOCK_SOURCE = ROOT / "dist" / "apache" / ".htaccess"
# Strict accepted marker prefix: exactly `# BEGIN NAAB GATE` /
# `# END NAAB GATE`, one literal space before any rest, no indentation.
STRICT_MARKER_RE = re.compile(r"^# (BEGIN|END) NAAB GATE(?: (?P<rest>\S.*))?$")
UTF8_BOM = b"\xef\xbb\xbf"
_VERSION = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
VERSION_RE = re.compile(_VERSION)
# Exact BEGIN grammars (anchored full matches after stripping outer
# whitespace). Any extra token or suffix makes the marker unknown, and
# the installer refuses fail-closed rather than guessing (audit FUP-02).
BEGIN_PATTERNS = [
    ("core", re.compile(rf"(?P<version>{_VERSION}) \[CORE\]")),
    ("bots", re.compile(rf"(?P<version>{_VERSION}) \[OPTIONAL BOTS MODULE \(not included by default\)\]")),
    ("hardening", re.compile(r"HARDENING \(optional companion module\)")),
    ("wordpress profile", re.compile(r"WORDPRESS PROFILE \(optional compatibility layer\)")),
]
# Known optional-module END tokens (exact).
OPTIONAL_KINDS = ("HARDENING", "WORDPRESS PROFILE")
CONFLICT_MARKERS = [
    ("8G FIREWALL", "the 8G Firewall appears to be installed already; running two request firewalls produces unpredictable 403s — remove one first"),
    ("7G FIREWALL", "the 7G Firewall appears to be installed already; remove it before installing NaaB Gate"),
    ("Block Bad Queries", "BBQ Firewall markers found; the PHP plugin and this .htaccess edition overlap — choose one layering intentionally (see docs)"),
]


class InstallError(Exception):
    pass


def _read(target):
    """Return (text, eol, existed). Refuses BOM-prefixed files fail-closed:
    Apache parses the BOM bytes as part of the first directive and returns
    HTTP 500 even without NaaB Gate, so there is no safe automatic edit."""
    target = pathlib.Path(target)
    if not target.exists():
        return "", "\n", False
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise InstallError(f"cannot read {target}: {exc}") from exc
    if raw.startswith(UTF8_BOM):
        raise InstallError(
            f"{target} starts with a UTF-8 BOM. Apache rejects BOM-prefixed "
            ".htaccess files (HTTP 500, 'Invalid command'), so automatic "
            "installation is refused and the file is unchanged. Remove the BOM "
            "in a text editor (save as UTF-8 without BOM), then re-run.")
    crlf_count = raw.count(b"\r\n")
    if (crlf_count and raw.count(b"\n") != crlf_count) or b"\r" in raw.replace(b"\r\n", b""):
        raise InstallError(
            f"{target} mixes line endings (LF/CRLF/CR). Automatic install/remove "
            "would rewrite lines outside the NaaB Gate block, so it is refused "
            "and the file is unchanged. Normalize the file to a single line-ending "
            "style in an editor (UTF-8 without BOM), then re-run.")
    eol = "\r\n" if crlf_count else "\n"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InstallError(
            f"{target} is not valid UTF-8 ({exc}); refusing to modify it automatically. "
            "Install manually per docs/en/installation.md.")
    return text.replace("\r\n", "\n"), eol, True


def _write(target, text_lf, eol):
    target = pathlib.Path(target)
    payload = text_lf.replace("\n", eol).encode("utf-8")
    # Preserve symlink targets rather than replacing the link with a regular file.
    if target.is_symlink():
        try:
            target.write_bytes(payload)
        except OSError as exc:
            raise InstallError(f"cannot write {target}: {exc}") from exc
        return
    tmp_path = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = pathlib.Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if target.exists():
            shutil.copymode(target, tmp_path)
        else:
            # mkstemp creates 0600; Apache on shared hosting needs world-readable .htaccess.
            os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise InstallError(f"cannot write {target}: {exc}") from exc


def _backup(target):
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    backup = pathlib.Path(str(target) + f".naabgate-backup-{stamp}")
    try:
        shutil.copy2(target, backup)
    except OSError as exc:
        raise InstallError(f"cannot create backup for {target}: {exc}") from exc
    return backup


def _is_marker_candidate(line):
    """Permissive first stage: does this line look like an intended NaaB Gate
    BEGIN/END marker despite altered whitespace, capitalization, leading
    indentation, or attached suffixes (e.g. `GATEfoo`, `BEGINNAABGATE`)?

    Candidates must still satisfy the strict grammar in _find_block; this
    stage only ensures near-matches fail closed instead of being silently
    ignored. Ordinary comments (not starting with BEGIN/END + NAAB + GATE
    as the first tokens) are not candidates.
    """
    stripped = line.lstrip(" \t")
    if not stripped.startswith("#"):
        return False
    tokens = [t.upper() for t in re.findall(r"[A-Za-z]+", stripped[1:])]
    if not tokens:
        return False
    if len(tokens) >= 3 and tokens[0].startswith(("BEGIN", "END")) \
            and tokens[1].startswith("NAAB") and tokens[2].startswith("GATE"):
        return True
    joined = "".join(tokens[:3])
    return joined.startswith(("BEGINNAABGATE", "ENDNAABGATE"))


def _classify_begin(rest):
    """Map the text after '# BEGIN NAAB GATE' to (kind, version|None) using
    exact anchored grammars; anything else is unknown (None)."""
    rest = rest.strip()
    for kind, pattern in BEGIN_PATTERNS:
        m = pattern.fullmatch(rest)
        if m:
            return kind, m.groupdict().get("version")
    return None, None


def _find_block(text):
    """Locate the core block with a marker state machine over all
    `# BEGIN/END NAAB GATE ...` lines (core, bots, hardening, wordpress).

    Returns the core span dict, or None when no core block exists. Raises
    InstallError for: marker candidates that fail the exact strict grammar
    (altered spacing/case/indentation or attached suffixes), unknown marker
    kinds (including BEGIN lines with trailing garbage), orphan END (any
    kind, including non-versioned like `# END NAAB GATE RC1`), nested BEGIN,
    mismatched END kind/version, duplicate blocks of any managed kind, or
    EOF inside a block.
    """
    core_span = None
    seen_kinds = set()
    current = None  # (kind, version, start_offset)
    offset = 0
    for line in text.splitlines(keepends=True):
        raw_line = line.rstrip("\r\n")
        m = None
        if _is_marker_candidate(raw_line):
            m = STRICT_MARKER_RE.match(raw_line)
            if not m:
                raise InstallError(
                    "malformed NaaB Gate markers: near-match marker line "
                    f"{raw_line.strip()!r} does not use the exact supported format "
                    "('# BEGIN NAAB GATE ...' / '# END NAAB GATE ...'); refusing to modify")
        line_end = offset + len(line)
        if m:
            action, rest = m.group(1), (m.group("rest") or "")
            if action == "BEGIN":
                kind, version = _classify_begin(rest)
                if kind is None:
                    raise InstallError(
                        f"malformed NaaB Gate markers: unknown BEGIN marker line {line.strip()!r}; refusing to modify")
                if current is not None:
                    raise InstallError(
                        f"malformed NaaB Gate markers: nested BEGIN ({kind}) inside {current[0]} block; refusing to modify")
                if kind in seen_kinds:
                    raise InstallError(
                        f"malformed NaaB Gate markers: duplicate {kind} blocks; refusing to modify")
                seen_kinds.add(kind)
                current = (kind, version, offset)
            else:  # END
                if current is None:
                    raise InstallError(
                        f"malformed NaaB Gate markers: orphan END marker line {line.strip()!r} without BEGIN; refusing to modify")
                # Classify END by its token shape, independently of BEGIN rules.
                token = rest.strip()
                if token in OPTIONAL_KINDS:
                    end_kind, end_version = token.lower(), None
                elif VERSION_RE.fullmatch(token):
                    end_kind, end_version = "versioned", token
                else:
                    raise InstallError(
                        f"malformed NaaB Gate markers: unknown END marker line {line.strip()!r}; refusing to modify")
                want_kind, want_version, start = current
                ok = (end_kind == want_kind) if want_kind in ("hardening", "wordpress profile") else (
                    end_kind == "versioned" and want_kind in ("core", "bots") and end_version == want_version)
                if not ok:
                    raise InstallError(
                        f"malformed NaaB Gate markers: END line {line.strip()!r} does not match "
                        f"open {want_kind} block (version {want_version}); refusing to modify")
                if want_kind == "core":
                    core_span = {"start": start, "end": line_end, "version": want_version}
                current = None
        offset = line_end
    if current is not None:
        raise InstallError(
            f"malformed NaaB Gate markers: unterminated {current[0]} block at end of file; refusing to modify")
    return core_span


def _warnings(text):
    lowered = text.lower()
    return [msg for marker, msg in CONFLICT_MARKERS if marker.lower() in lowered]


def status(target):
    try:
        text, _eol, existed = _read(target)
    except InstallError as exc:  # BOM / non-UTF-8: report, do not crash
        return {"exists": pathlib.Path(target).exists(), "installed": False,
                "version": None, "malformed": str(exc), "warnings": []}
    result = {"exists": existed, "installed": False, "version": None,
              "malformed": None, "warnings": _warnings(text)}
    if existed:
        try:
            block = _find_block(text)
        except InstallError as exc:
            result["malformed"] = str(exc)
            return result
        if block:
            result["installed"] = True
            result["version"] = block["version"]
    return result


def _core_block_text():
    try:
        return CORE_BLOCK_SOURCE.read_text(encoding="utf-8").replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise InstallError(
            f"cannot read the NaaB Gate core block source {CORE_BLOCK_SOURCE}: {exc}. "
            "Run the installer from a complete NaaB Gate installation/release archive.") from exc


def install(target, apply=False):
    target = pathlib.Path(target)
    if not target.parent.exists():
        raise InstallError(f"target directory does not exist: {target.parent}")
    text, eol, existed = _read(target)
    block = _find_block(text) if existed else None  # raises InstallError if malformed
    if block:
        raise InstallError(
            f"NaaB Gate {block['version']} is already installed in {target}. "
            "Refusing to install a duplicate. Use 'remove' first to reinstall/update.")
    warnings = _warnings(text)
    core_block = _core_block_text()
    new_text = core_block.rstrip("\n") + "\n\n" + text if existed and text else core_block
    # Validate the assembled text before creating backups or modifying disk so
    # a corrupt/malformed core block source fails closed without touching target.
    verified = _find_block(new_text)
    if not verified:
        raise InstallError(
            f"core block source {CORE_BLOCK_SOURCE} did not produce a valid NaaB Gate core block; "
            "refusing to modify target")
    plan_lines = [
        f"{'APPLY' if apply else 'DRY RUN'}: install NaaB Gate core block into {target}",
        f"  file {'exists' if existed else 'will be created'}, {len(text.splitlines())} existing lines preserved outside the block",
        f"  block lines: {len(core_block.splitlines())}, inserted at the top (before application rewrite rules such as WordPress permalinks)",
    ]
    for w in warnings:
        plan_lines.append(f"  WARNING (conflict): {w}")
    if apply:
        backup = _backup(target) if existed else None
        _write(target, new_text, eol)
        plan_lines.append(f"  backup: {backup}" if backup else "  backup: none (new file)")
        plan_lines.append(f"  installed NaaB Gate {verified['version']}")
    else:
        plan_lines.append("  re-run with --yes to apply. A timestamped backup (.naabgate-backup-*) will be created first.")
    return "\n".join(plan_lines)


def remove(target, apply=False):
    target = pathlib.Path(target)
    text, eol, existed = _read(target)
    if not existed:
        raise InstallError(f"target does not exist: {target}")
    block = _find_block(text)  # raises InstallError if malformed
    if not block:
        raise InstallError(f"no NaaB Gate core block found in {target}; nothing to remove")
    end = block["end"]
    # The installer inserts at the top followed by exactly one blank-line
    # separator. Consume only that separator (only for a top-of-file block)
    # so install/remove restores the original bytes exactly, including any
    # leading blank lines the file already had. No other whitespace is touched.
    if block["start"] == 0 and text[end:end + 1] == "\n":
        end += 1
    new_text = text[:block["start"]] + text[end:]
    plan_lines = [
        f"{'APPLY' if apply else 'DRY RUN'}: remove NaaB Gate {block['version']} block from {target}",
        f"  {len(text.splitlines())} lines -> {len(new_text.splitlines())} lines; unrelated content preserved",
    ]
    backup = None
    if apply:
        backup = _backup(target)
        _write(target, new_text, eol)
        plan_lines.append(f"  backup: {backup}")
        plan_lines.append("  rollback: restore the backup file over the target if needed")
    else:
        plan_lines.append("  re-run with --yes to apply. A timestamped backup (.naabgate-backup-*) will be created first.")
    return {"plan": "\n".join(plan_lines), "backup": backup}


def run_interactive(input_fn=input, print_fn=print):
    """Guided simple mode (no command-line arguments needed).

    Always shows the dry-run plan first and changes nothing unless the
    user explicitly answers y at the confirmation prompt.
    """
    print_fn("NaaB Gate installer (simple mode)")
    print_fn("You will see a plan first. Nothing changes unless you answer y at the end.")
    try:
        target = input_fn("Path to your .htaccess file [./.htaccess]: ").strip() or "./.htaccess"
        choice = input_fn("What should I do? [1] Install  [2] Check status  [3] Remove  (default 1): ").strip() or "1"
        if choice == "2":
            st = status(target)
            print_fn(f"target: {target}")
            print_fn(f"exists: {st['exists']}  installed: {st['installed']}  version: {st['version']}")
            if st.get("malformed"):
                print_fn(f"MALFORMED: {st['malformed']}")
            for w in st["warnings"]:
                print_fn(f"WARNING: {w}")
            return 0
        if choice == "3":
            print_fn(remove(target, apply=False)["plan"])
            if input_fn("Apply removal? [y/N]: ").strip().lower() == "y":
                print_fn(remove(target, apply=True)["plan"])
            else:
                print_fn("No changes made.")
            return 0
        if choice == "1":
            print_fn(install(target, apply=False))
            if input_fn("Apply? [y/N]: ").strip().lower() == "y":
                print_fn(install(target, apply=True))
            else:
                print_fn("No changes made. Re-run and answer y when you are ready.")
            return 0
        print_fn("Unknown choice; no changes made.")
        return 1
    except InstallError as exc:
        print_fn(f"error: {exc}")
        return 1
    except (EOFError, KeyboardInterrupt):
        print_fn("input closed; no changes made.")
        return 1


def main(argv=None):
    args_list = list(sys.argv[1:]) if argv is None else list(argv)
    if not args_list:
        return run_interactive()
    parser = argparse.ArgumentParser(description="Safe NaaB Gate .htaccess block installer")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("install", "remove", "status"):
        p = sub.add_parser(name)
        p.add_argument("--target", required=True, help="path to the .htaccess file")
        if name in ("install", "remove"):
            p.add_argument("--yes", action="store_true", help="actually modify the file (default: dry-run plan)")
    args = parser.parse_args(args_list)
    try:
        if args.command == "status":
            st = status(args.target)
            print(f"target: {args.target}")
            print(f"exists: {st['exists']}  installed: {st['installed']}  version: {st['version']}")
            if st.get("malformed"):
                print(f"MALFORMED: {st['malformed']}")
            for w in st["warnings"]:
                print(f"WARNING: {w}")
            return 0
        if args.command == "install":
            print(install(args.target, apply=args.yes))
            return 0
        result = remove(args.target, apply=args.yes)
        print(result["plan"])
        return 0
    except InstallError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
