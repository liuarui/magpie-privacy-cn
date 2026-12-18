# magpie-privacy-cn

[![npm](https://img.shields.io/npm/v/magpie-privacy-cn.svg)](https://www.npmjs.com/package/magpie-privacy-cn)

An offline, deterministic privacy plugin for [Magpie](https://github.com/yetone/magpie). It adds structured identifiers common in Chinese and cross-border workflows:

- Unified Social Credit Codes (checksum validated)
- Mainland China vehicle plates, including new-energy plates
- 15- and 18-digit resident ID numbers (province, date and checksum validated)
- Hong Kong Identity Card numbers (bracketed or labelled, checksum validated)
- Taiwan national ID and new ARC numbers (checksum validated)
- Mainland landlines (area code and local number)
- Email addresses with a non-ASCII local part (compatibility mapping)
- Vehicle Identification Numbers (17 characters, ISO 3779 check digit)
- IMEI numbers after an IMEI label (Luhn checked)
- One-time verification codes after Chinese or English labels
- WeChat IDs (微信号, vx, wx, WeChat ID, wxid_…)
- QQ numbers and QQ group numbers
- ICCIDs after an ICCID/SIM label, or unlabelled Chinese `8986…` numbers (Luhn checked)
- Card security codes (CVV/CVC) after a card or security-code label
- Travel documents after a permit label: Home Return Permit, Taiwan Compatriot Permit, and mainland travel permits for Hong Kong, Macau and Taiwan

The detector has no model weights, makes no network requests and keeps no state. It reads the texts Magpie sends on stdin and returns UTF-8 byte offsets over Magpie's privacy protocol (`privacyRules` and, on older releases, `privacyModels`).

Requires Magpie v0.1.4753 or newer for legacy `privacyModels` mode; `privacyRules` mode needs a Magpie release with rule-pack support ([yetone/magpie#10262](https://github.com/yetone/magpie/issues/10262)).

## Install

Install the package by name:

```sh
magpie plugin add magpie-privacy-cn
```

You can also use **Plugins → Install** in Magpie and enter `magpie-privacy-cn`.

### Magpie with `privacyRules`

Magpie versions that support `magpie.privacyRules` load this package as a rule pack. In **Settings → Privacy**, turn on **Mask personal data**, then turn on **Silencer** and enable the individual categories you want. Turning on the group switch enables every category at once; you can also enable only the ones you need. The rule pack runs only while **Mask personal data** is on. No weights path and no model selection are needed.

### Older Magpie releases

Magpie requires an absolute model path, and that directory must already exist. The package's `weights` directory is that placeholder; the detector never reads or writes it.

Linux, macOS and Windows (Git Bash or a POSIX shell):

```sh
p="$HOME/.config/magpie/plugins/node_modules/magpie-privacy-cn/weights"
test -d "$p"
magpie plugin options magpie-privacy-cn \
  "{\"models\":[{\"id\":\"cn-v1\",\"name\":\"Silencer\",\"path\":\"$p\",\"minScore\":0.5}]}"
```

If `XDG_CONFIG_HOME` is set, use `$XDG_CONFIG_HOME/magpie` instead of `$HOME/.config/magpie`. In portable mode, Magpie keeps its data in `data/` beside the app, so the path is `<portable-data>/plugins/node_modules/magpie-privacy-cn/weights`.

Windows PowerShell:

```powershell
$p = Join-Path $HOME ".config\magpie\plugins\node_modules\magpie-privacy-cn\weights"
if (-not (Test-Path $p)) { throw "weights path not found: $p" }
$o = @{ models = @(@{ id = "cn-v1"; name = "Silencer"; path = $p; minScore = 0.5 }) } |
  ConvertTo-Json -Compress -Depth 5
magpie plugin options magpie-privacy-cn $o
```

You can also use the **Options** editor on the Plugins page and replace `/ABSOLUTE/PATH/TO/magpie-privacy-cn/weights` with the real path.

Then open **Settings → Privacy**, choose **Silencer** and turn the local model on.

## Marketplace

Published on npm as `magpie-privacy-cn` and listed in Magpie's community plugin list ([magpie-community/plugins#2501](https://github.com/magpie-community/plugins/pull/2501)) as **Silencer**.

The registry now has a `privacy` kind, so the listing appears under **Privacy** on Magpie v0.1.6493 or newer ([yetone/magpie#10170](https://github.com/yetone/magpie/issues/10170)). The package has no `main` or `exports`, so Magpie loads it only for its privacy features in **Settings → Privacy**. It declares both `magpie.privacyRules` and `magpie.privacyModels`: new Magpie uses the rule pack, while older Magpie falls back to the local model.

## Limits

In `privacyModels` mode, Magpie uses the selected privacy model in place of the currently selected local neural model; it does not add two models together. In `privacyRules` mode, each category is an independent switch under **Mask personal data**. This plugin is a deterministic detector, not a free-text name or address model. Magpie's own redaction rules still run and may win over a plugin span. The plugin focuses on gaps rather than duplicating Magpie's built-in rules for API keys, generic passwords, bank cards, passports and mainland mobile numbers. Hong Kong IDs without parentheses require an explicit label; Taiwan IDs cover the national format (1/2) and the new ARC format (8/9).

In legacy `privacyModels` mode, Magpie requires an ASCII-leading span for `private_email`. An email whose local part contains Chinese is therefore reported as `private_address`, so it is still masked, but its placeholder reads `ADDRESS`. In `privacyRules` mode it is reported as `EMAIL_CN`.

Legacy `privacyModels` support is best-effort. Older Magpie releases pass model spans through neural-model post-filters that can discard newer categories such as OTP/CVV, VIN, IMEI, ICCID, QQ, WeChat and travel documents. Use `privacyRules` for the full rule set.

## Labels

| Value | `privacyRules` label | Legacy `privacyModels` mapping (best effort) |
| --- | --- | --- |
| Unified Social Credit Code | `USCC` | `account_number` |
| Resident ID | `ID_CARD` | `account_number` |
| Hong Kong Identity Card | `HKID` | `account_number` |
| Taiwan national ID / new ARC | `TW_ID` | `account_number` |
| Mainland vehicle plate | `PLATE` | `account_number` |
| Landline | `LANDLINE` | `private_phone` |
| Non-ASCII email | `EMAIL_CN` | `private_address` |
| Vehicle Identification Number | `VIN` | `account_number` |
| IMEI | `IMEI` | `account_number` |
| ICCID / SIM card number | `ICCID` | `account_number` |
| One-time verification code | `OTP` | `secret` |
| Card security code (CVV/CVC) | `CVV` | `secret` |
| WeChat ID | `WECHAT_ID` | `account_number` |
| QQ number | `QQ` | `account_number` |
| Travel document | `TRAVEL_DOCUMENT` | `account_number` |

## Platforms

The npm package ships macOS, Linux and Windows binaries for amd64 and arm64. On macOS and Linux, `bin/detect` is a small POSIX shell launcher that runs the matching binary next to it. On Windows, Magpie resolves `bin/detect` to `bin/detect.exe`, which is the x64 build; Windows on ARM runs it under x64 emulation. No Node, Bun or Python runtime is needed.

Magpie's local rule check (the **Found in its files** box on a plugin's page) tags compiled executables as **Program file** warnings. Because the package carries every platform's build, all seven executables — `bin/detect.exe` and the six `magpie-privacy-cn-*` binaries — are listed on every computer. The formats it names (Mach-O, ELF, Windows) come from the files' real headers; this is not a misread or a false positive. The check simply cannot read compiled code, so it lists what it cannot inspect. This is expected for this plugin and does not mean the check failed.

## Update and remove

```sh
magpie plugin update
magpie plugin rm magpie-privacy-cn
```

Removing the package removes the placeholder `weights` directory with it. If the plugin was the selected privacy model, choose another model in **Settings → Privacy** afterwards.

## Development

```sh
npm test
npm run build
npm run check
npm run check:install
```

`npm run build` rebuilds all six binaries and regenerates `bin/SHA256SUMS`. `npm run check:install` packs the tarball, installs it into a temporary project and speaks the real protocol to the installed launcher.

Releases are published by `.github/workflows/release.yml` when a `v*` tag is pushed. The workflow builds `bin/` from the tagged commit and publishes with npm provenance, so each npm version can be traced back to its commit and workflow run. `bin/` is not committed.

The package is MIT-licensed. Magpie's own privacy rules remain in force.
