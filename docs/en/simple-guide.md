# Simple guide — protection in 3 steps

You do **not** need to read the full documentation to use NaaB Gate. This page is the
whole beginner path. Everything advanced is optional and linked at the bottom.

## Step 1 — Back up

In your hosting file manager (or FTP), copy your site's `.htaccess` file to
`.htaccess.backup` (same folder). This is your undo button.

## Step 2 — Install (choose one way)

### Way A — no shell needed (shared hosting, recommended for most users)

1. Download the latest published release archive (`naab-gate-1.0.0-apache.zip`)
   from the GitHub Release — or, if you obtained this 1.1.1 tree directly
   (it is not yet tagged or published), open `dist/apache/.htaccess` in it.
2. Copy **the whole text** of that file.
3. Open your site's `.htaccess` in the file manager and paste it at the **very top**,
   before the `# BEGIN WordPress` block (if present). Save.

Done. You do **not** need the `.optional` files. Ignore them — they are for advanced
users only.

### Way B — with a terminal (guided)

```bash
python scripts/install.py          # asks 2 questions, shows a plan, applies only on "y"
```

Or with explicit commands (see installation.md). The installer always backs up first.

## Step 3 — Check it works

Visit your homepage (should load normally), then open:

```
https://YOUR-SITE/.env
```

It should show **403 Forbidden**. If your homepage also shows 403 or 500, see
“Something broke?” below.

## Something broke?

1. **Undo instantly:** restore your `.htaccess.backup` from Step 1 (or delete the pasted
   block between `# BEGIN NAAB GATE` and `# END NAAB GATE`).
2. **Is NaaB Gate the cause?** Add this *before* the block, save, reload the broken page:

   ```apache
   <IfModule mod_rewrite.c>
       RewriteEngine On
       RewriteRule .* - [E=NAAB_GATE_DISABLE:1]
   </IfModule>
   ```

   If the page works now, NaaB Gate caused it — and you must **remove this snippet**
   again afterwards (it turns the firewall off completely).
3. **Fix just that one thing:** most breakages are a single rule colliding with a
   specific page (e.g. a search). Copy the snippet in
   [troubleshooting.md](troubleshooting.md) for that rule, scoped to the affected path
   only. Never disable the whole firewall as a permanent fix.

## What you can safely ignore (for now)

- Optional bots module, hardening module, WordPress profile — advanced extras.
- Nginx edition — only if your server is Nginx instead of Apache.
- Exclusion/env-var details, logging formats, performance notes — read them only
  when you need them (links below).

## Limits in one sentence

This edition blocks attack-shaped URLs and query strings before your app runs; it
cannot see POST bodies/uploads. Full list: [limitations.md](limitations.md).

## When to read more

- Install options & hosting requirements: [installation.md](installation.md)
- Configuration & exclusions: [configuration.md](configuration.md)
- Problems: [troubleshooting.md](troubleshooting.md)
- What each rule does: [rule-reference.md](rule-reference.md)
- Removing/updating (undo): [updating-and-removal.md](updating-and-removal.md)
