# Changelog

## 3.7.4 (security)

- **Private keys are now hidden completely.** Earlier versions replaced only the
  `-----BEGIN PRIVATE KEY-----` line and left the key itself in the output. Now the whole block is
  replaced, for RSA, EC, DSA, OpenSSH, PKCS#8, encrypted, PGP and PuTTY keys, on one line, inside
  JSON, or cut off before the END line.

If you sent a private key through an earlier version, replace that key.

## 3.7.3 (security)

- **`--unmask` can no longer show a value from another document.** Numbering restarted on every
  run, so a second run's `[US_SSN_1]` replaced the first one in the vault. Numbers now continue
  across runs, across parallel runs and after `--clear-vault`.
- Passing your own `vault` dictionary to `protect_relay_text` no longer overwrites its entries.
- Values with full-width or invisible characters are kept exactly as written, not simplified.
- The vault and configuration files are readable by your user account only, and are replaced in
  one step so an interrupted run cannot damage them. They are still plain text.
- Protected terms are found next to hyphens (`Aurora` in `aurora-db01`), as in the SafeRelay apps.

### Before you upgrade

Values overwritten by an earlier version cannot be recovered. Do not trust `--unmask` for text
made by 3.7.2 or earlier if SafeRelay has run more than once since. Run `saferelay --clear-vault`
after upgrading to make old placeholders report "not found" instead.

### Behavior changes

- With a vault, a value seen before keeps its placeholder, and numbers no longer start at 1 in
  every run. Without a vault, output is unchanged.
- SafeRelay stops with exit code 2 and prints no text when its configuration or vault cannot be
  read, or when `SAFEPASTE_REDIS_URL` is set but Redis is not available. Before, it silently
  continued with an empty vault or default settings.

No command, option, import or placeholder format changed. `--pro` still works without a license check; the
README now says so.
