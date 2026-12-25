# Windows PE Authenticode & Cross-OS Code-Signing Parity Audit (44 Apps, 2026-12)

Generated `2026-12-25T03:33:25Z` from official GitHub Release Windows archives matching `docs/parity_3os_2026-12.json`, cross-referenced with macOS `LC_CODE_SIGNATURE` results from `docs/macos_codesign_2026-12.json`. All archives were unpacked strictly offline with Python `zipfile` / `7z` and inspected with Python `struct` + `openssl` (zero downloaded binaries executed; every archive deleted immediately).

## Summary

- **Apps audited:** `44`
- **Main Windows Electron `.exe` Authenticode-signed:** `24/44` (54.5%)
- **Timestamped main `.exe` signatures:** `23/24`
- **Outer installer `.exe` signed (among `.exe` installers):** `16/25`
- **Installer-only signing gap (signed installer, unsigned app `.exe`):** `1/25`
- **Self-signed main `.exe`:** `0/44`
- **SHA-1-only main `.exe` signatures:** `0/44`
- **Dual-signed (legacy SHA-1 primary + nested SHA-256 `1.3.6.1.4.1.311.2.4.1`):** `1/44`
- **Cross-OS signing parity (Windows Authenticode vs macOS Developer ID):**
  - Signed on **both** Windows & macOS: `24/44`
  - Signed on **macOS only** (unsigned Windows `.exe`): `16/44`
  - Signed on **Windows only** (unsigned or ad-hoc macOS): `0/44`
  - Unsigned / ad-hoc on **both**: `4/44`

## Interpretation Notes

- `signed=True` here checks for an embedded PE Authenticode `WIN_CERT_TYPE_PKCS_SIGNED_DATA` table and extracts leaf certificate metadata via `openssl`; it does **not** perform Windows SmartScreen/online CRL/OCSP trust-chain verification.
- Unpacking `.exe` installers separates whether the **outer installer** and the **installed main Electron executable** are both signed (an installer-only signature leaves the installed runtime executable unsigned — e.g. `RSSNext/Folo desktop/v1.19.0`, where `Folo-1.19.0-windows-x64.exe` is signed by `SignPath Foundation` while `Folo.exe` inside carries zero `WIN_CERTIFICATE` blobs).
- `vercel/hyper v3.4.1` uses legacy dual-signing: primary `md_algs` is `sha1` with a nested `1.3.6.1.4.1.311.2.4.1` SHA-256 signature and timestamp (verified directly via `openssl asn1parse` + `openssl pkcs7 -inform DER`, `rc=0`, `algs=['sha256']`, `has_ts=True`). Similarly, `buttercup/buttercup-desktop v2.28.1` nested CMS decoding confirmed `sha256` with no timestamp (`has_ts=False`).

## Per-App Matrix

| Repository | Tag (W) | App PE Signed | Installer Signed | Digest | Signer CN | macOS Signing | W `AsarInt` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `altair-graphql/altair` | `v8.5.15` | NO | NO | `-` | - | yes (HR) | OFF |
| `antares-sql/antares` | `v1.0.0` | NO | NO | `-` | - | ad-hoc | OFF |
| `balena-io/etcher` | `v2.1.12` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `dbgate/dbgate` | `v7.4.0` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `emqx/MQTTX` | `v1.14.1` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `ferdium/ferdium-app` | `v7.2.3` | NO | NO | `-` | - | yes (HR) | ON |
| `gitify-app/gitify` | `v8.4.0` | NO | NO | `-` | - | yes (HR) | ON |
| `headsetapp/headset-electron` | `v4.2.1` | NO | NO | `-` | - | yes (HR) | N/A |
| `httpie/desktop` | `v2025.2.0` | NO | NO | `-` | - | yes (HR) | OFF |
| `Legcord/Legcord` | `v1.3.1` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `marktext/marktext` | `v0.24.0` | NO | n/a (zip) | `-` | - | ad-hoc | OFF |
| `massCodeIO/massCode` | `v6.5.1` | NO | NO | `-` | - | yes (HR) | OFF |
| `pulsar-edit/pulsar` | `v1.133.1` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `RSSNext/Folo` | `desktop/v1.19.0` | NO | yes | `-` | - | yes (HR) | ON |
| `sindresorhus/caprine` | `v2.61.0` | NO | NO | `-` | - | yes (HR) | OFF |
| `upscayl/upscayl` | `v2.15.0` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `Vencord/Vesktop` | `v1.7.3` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `viarotel-org/escrcpy` | `v3.3.1` | NO | n/a (zip) | `-` | - | NO | OFF |
| `VSCodium/vscodium` | `1.143.17232` | NO | n/a (zip) | `-` | - | yes (HR) | OFF |
| `ytmdesktop/ytmdesktop` | `v2.1.0` | NO | NO | `-` | - | NO | ON |
| `arduino/arduino-ide` | `2.3.11` | yes | n/a (zip) | `sha256` | Arduino SA | yes (HR) | OFF |
| `Automattic/simplenote-electron` | `v2.27.3` | yes | yes | `sha256` | Automattic Inc. | yes (HR) | OFF |
| `beekeeper-studio/beekeeper-studio` | `v6.3.7` | yes | yes | `sha256` | Beekeeper Studio | yes (HR) | OFF |
| `bitwarden/clients` | `desktop-v2026.11.2` | yes | n/a (7z) | `sha256` | Bitwarden Inc. | yes (HR) | ON |
| `buttercup/buttercup-desktop` | `v2.28.1` | yes | yes | `sha256` | MadDev Oy | yes (HR) | OFF |
| `CherryHQ/cherry-studio` | `v2.2.11` | yes | yes | `sha256` | 上海千彗科技有限公司 | yes (HR) | OFF |
| `electron/fiddle` | `v0.39.0` | yes | yes | `sha256` | OpenJS Foundation | yes (HR) | OFF |
| `Eugeny/tabby` | `v1.0.238` | yes | n/a (zip) | `sha256` | Eugen Pankov Softwareentwicklung | yes (HR) | OFF |
| `Heroic-Games-Launcher/HeroicGamesLauncher` | `v2.22.4` | yes | yes | `sha256` | SignPath Foundation | yes (HR) | OFF |
| `laurent22/joplin` | `v3.7.27` | yes | yes | `sha256` | Joplin | yes (HR) | OFF |
| `logseq/logseq` | `2.0.4` | yes | n/a (zip) | `sha256` | Logseq | yes (HR) | OFF |
| `lutzroeder/netron` | `v9.4.1` | yes | yes | `sha256` | Lutz Roeder | yes (HR) | OFF |
| `mattermost/desktop` | `v6.4.3` | yes | n/a (zip) | `sha256` | Mattermost | yes (HR) | OFF |
| `mongodb-js/compass` | `v1.55.0` | yes | n/a (zip) | `sha256` | MongoDB | yes (HR) | OFF |
| `RocketChat/Rocket.Chat.Electron` | `4.20.0` | yes | yes | `sha256` | Rocket.Chat Technologies Corp. | yes (HR) | ON |
| `session-foundation/session-desktop` | `v1.19.2` | yes | yes | `sha256` | Session Technology Stiftung | yes (HR) | OFF |
| `standardnotes/app` | `@standardnotes/desktop@3.203.0` | yes | yes | `sha256` | Proton AG | yes (HR) | OFF |
| `streetwriters/notesnook` | `v3.4.15` | yes | yes | `sha256` | Streetwriters Private Limited | yes (HR) | OFF |
| `toeverything/AFFiNE` | `v0.27.4` | yes | yes | `sha256` | TOEVERYTHING PTE. LTD. | yes (HR) | ON |
| `trezor/trezor-suite` | `v26.12.1` | yes | yes | `sha256` | Trezor Company s.r.o. | yes (HR) | ON |
| `triliumnext/Trilium` | `v0.108.1` | yes | n/a (zip) | `sha256` | NETINVENT | yes (HR) | ON |
| `usebruno/bruno` | `v4.4.0` | yes | n/a (zip) | `sha256` | Bruno Software Inc | yes (HR) | OFF |
| `vercel/hyper` | `v3.4.1` | yes | yes | `sha1+nested-sha256` | Vercel Inc | yes (HR) | OFF |
| `wavetermdev/waveterm` | `v0.14.5` | yes | n/a (zip) | `sha256` | Command Line Inc | yes (HR) | OFF |
