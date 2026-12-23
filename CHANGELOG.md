# Changelog

## 0.3.2 — 2026-12-23

- Renamed the privacy rules display name to `Silence 脱敏`.
- Kept the npm package identity unchanged so existing installations can update normally.

## 0.3.1 — 2026-12-23

- Rewrote the marketplace description so the plugin's purpose is clear at a glance.
- Explained that sensitive text is masked before prompts reach AI.
- Added direct setup wording for **Settings → Privacy**.

## 0.3.0 — 2026-12-23

- Added crypto wallet address detection for common chains.
- Added private key and mnemonic phrase detection with strict context checks.
- Kept ordinary words such as `wallet`, `private key`, `seed phrase`, and chain names from triggering by themselves.
- Published from GitHub Actions with npm provenance.

## 0.2.2 — 2026-12-19

- Added searchable English labels for privacy rule categories.
- Documented how labels such as `PLATE`, `OTP`, and `CRYPTO_ADDRESS` map to settings.

## 0.2.1 — 2026-12-18

- Added common API key formats, including GitHub and Sub2API.
- Added step-by-step Magpie setup instructions.

## 0.2.0 — 2026-12-16

- Added the native `magpie.privacyRules` manifest.
- Added 19 configurable privacy rule categories.
- Added checks for Chinese identity documents, contact details, vehicle and device identifiers, verification codes, payment codes, API keys, and crypto material.
