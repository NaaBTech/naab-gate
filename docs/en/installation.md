# Installation

## Requirements

- Apache HTTP Server 2.4.x with `mod_rewrite` loaded.
- `.htaccess` enabled for your site directory (`AllowOverride` must permit rewrite rules;
  typical shared-hosting WordPress setups qualify).
- The **effective** directory configuration must allow per-directory rewrite execution:
  at least one of `Options FollowSymLinks` or `Options SymLinksIfOwnerMatch` must be in
  effect for the directory (globally by the host, or in your configuration). With both
  off, Apache logs `AH00670` and per-directory `RewriteRule`s — NaaB Gate included — do
  not run, which looks like the whole site is blocked. Most hosts enable one of them;
  if you cannot verify, ask your hosting provider. NaaB Gate deliberately does not add
  `Options +FollowSymLinks` to the product block: shared-hosting policy and
  `AllowOverride Options` vary, and forcing symlinks can be a host security decision.
- A text editor / FTP / hosting file manager. No PHP, database, or root access is needed.

If `.htaccess` is disabled or `mod_rewrite` is missing, the core block is inert (it is wrapped
in `<IfModule mod_rewrite.c>`), but you have no firewall. Check with your host if unsure.

## Before you start

1. **Back up your current `.htaccess`.** Copy it to e.g. `.htaccess.backup-2026-12-18`.
   Every rollback path in this document depends on that copy.
2. Note the line endings of your file. The installer preserves CRLF vs LF automatically;
   manual editors sometimes convert them — Apache tolerates both, but keep the file consistent.
3. If your editor saved the file as "UTF-8 with BOM", fix that first: Apache rejects
   BOM-prefixed `.htaccess` files with HTTP 500 (`Invalid command`), with or without
   NaaB Gate. The installer refuses BOM files fail-closed (no change, no backup) and
   tells you to remove the BOM and re-run.

## Option A — installer script (recommended where you have shell/Python)

From a checkout of this repository:

```bash
# 1. Dry-run plan (changes nothing, shows warnings and preserved-line count)
python scripts/install.py install --target /path/to/site/.htaccess

# 2. Apply (creates a timestamped .naabgate-backup-* file first)
python scripts/install.py install --target /path/to/site/.htaccess --yes

# 3. Check state at any time
python scripts/install.py status --target /path/to/site/.htaccess
```

The installer inserts the marked core block at the **top** of the file, before any existing
rules (including WordPress permalinks), preserves all existing content, refuses to install
twice, and warns if it detects another firewall's markers (8G/7G/BBQ).

## Option B — manual paste

1. Open `dist/apache/.htaccess` from this repository.
2. In your site's `.htaccess`, paste the whole block — from `# BEGIN NAAB GATE` to
   `# END NAAB GATE` — **before** your existing rewrite rules (before the
   `# BEGIN WordPress` block on WordPress sites).
3. Save and upload. Do not paste it twice, and do not paste the `.optional` files yet.

Optional modules (`bots.htaccess.optional`, `cookie.htaccess.optional`, `hardening.htaccess.optional`,
`wordpress.htaccess.optional`) are appended **after** the core block only when you understand
their requirements — see [configuration.md](configuration.md).

## Verify it works

```bash
# Legitimate request — expect 200 (or your normal response)
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/

# Attack-shaped request — expect 403
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"

# Sensitive file probe — expect 403
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/.env
```

Then run through your site's critical flows manually (login, search, contact form, checkout
if applicable). If something legitimate returns 403, follow
[troubleshooting.md](troubleshooting.md) — do not just delete the whole block.

## Subdirectory installations

Install the block in the `.htaccess` of the directory you want to protect (for WordPress in a
subdirectory, that subdirectory's `.htaccess`). The block contains no `RewriteBase`, so it
works unchanged at any depth — this is integration-tested.

## Updating

Pull the new version, then run `python scripts/install.py install --target … --yes`:
the installer upgrades the existing core block **in place** at its current
position (mode/exclusion lines above it stay above it, unrelated content and
file mode are preserved, a backup is taken first; manual edits inside the
markers are replaced wholesale). Remove+reinstall is not needed.
Manual equivalent: replace the text between the BEGIN/END markers with the new block.

## Removal and rollback

See [updating-and-removal.md](updating-and-removal.md). Short version: remove the marked
block (installer `remove` does this), or restore your pre-install backup.
