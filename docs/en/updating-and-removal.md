# Updating and removing NaaB Gate

## Updating

With the installer (preserves everything outside the block, backs up first):

```bash
# In-place upgrade: install replaces the existing core block at its current
# position (mode/exclusion lines above it stay above it; manual edits INSIDE
# the markers are replaced wholesale — the backup keeps them).
python scripts/install.py install --target /path/to/.htaccess          # dry-run plan
python scripts/install.py install --target /path/to/.htaccess --yes    # apply
```

Manually: replace the text between `# BEGIN NAAB GATE … [CORE]` and `# END NAAB GATE`
with the new `dist/apache/.htaccess` block. The optional modules update the same way
(each has its own markers). Never stack two versions of the block.

Note: a brief 1.0.0 archive build used an intermediate mixed-case marker
spelling. The installer refuses such blocks fail-closed: remove a block written
with that spelling manually (delete the text between its BEGIN and END marker
lines), then install the new block. Generated blocks use `# BEGIN NAAB GATE …`;
when updating manually, replace the whole block with the new block (do not just
rename its marker lines).

Breaking-change policy: rule IDs are stable once released. A rule whose pattern changes
semantically keeps its ID only if its positive/negative corpus intent is unchanged;
otherwise it gets a new ID and the old one is retired in the changelog. Exclusion env vars
(`NAAB_GATE_EXCLUDE_NG0xx`) follow the rule ID.

## Removing

```bash
python scripts/install.py remove --target /path/to/.htaccess --yes
```

or manually delete the marked block(s). Verify afterwards:

- the homepage and login still load;
- a previously blocked probe (installation.md) now returns its non-firewall status
  (usually 200/404 on the origin) — proving the block is really gone;
- no `.naabgate-backup-*` files remain inside the web root (move backups outside the
  document root or delete them — a backup `.htaccess` copy in the web root is not served
  as configuration, but treat backup hygiene as part of removal).

## Rollback

Every installer write — install, update, remove — first copies the target to
`<target>.naabgate-backup-YYYYMMDD-HHMMSS-<microseconds>`. To roll back, copy that file back over
`.htaccess`. If you installed manually, your pre-install backup serves the same purpose.

## Leaving no trace

NaaB Gate core needs no database, cron, daemon, or server restart at any point in its
lifecycle. Removal is complete when the block text is gone from `.htaccess` (and any
E-flag exclusion snippets you added — grep for `NAAB_GATE_` in the file).
