# macOS Electron Code-Signature, Hardened Runtime & Entitlements Audit (2026-12)

Generated `2026-12-25T03:20:23Z` from official GitHub Release macOS `.zip` archives matching `docs/macos_integrity_2026-12.json`. All Mach-O `LC_CODE_SIGNATURE` (`CS_SuperBlob` / `CS_CodeDirectory` / `CSSLOT_ENTITLEMENTS`) inspection was performed strictly offline with Python stdlib (`struct` + `plistlib`) without executing any downloaded binary.

## Summary

- **Apps audited:** `46`
- **Signed (all Mach-O slices):** `44/46` (95.7%)
- **Unsigned / no `LC_CODE_SIGNATURE`:** `2/46` (4.3%)
- **Ad-hoc signed (`CS_ADHOC`):** `2/46` (4.3%)
- **Hardened Runtime (`CS_RUNTIME = 0x10000`, all slices):** `42/46` (91.3%)
- **`disable-library-validation` (main binary):** `23/46` (50.0%)
- **`allow-dyld-environment-variables` (main binary):** `13/46` (28.3%)
- **`disable-executable-page-protection` (main binary):** `2/46` (4.3%)
- **`get-task-allow` / `cs.debugger` (main binary):** `0/46` / `2/46`
- **TCC privacy entitlements (`audio-input`, `camera`, `apple-events`, etc.):** `19/46` (41.3%)
- **Helper `.app` weaker than main (extra injection ent or missing `CS_RUNTIME` while main enforces `CS_RUNTIME`):** `5/46`
- **Main binary with any injection entitlement (`dlv`, `dyld`, `dep`, `dbg`, or `get-task-allow`):** `29/46` (63.0%)
- **Compound exposure (injection entitlement + `RunAsNode=ON` or `NODE_OPTIONS=ON` or `AsarInt!=ON`):** `27/46` (58.7%)

## Methodology & Fair Interpretation Notes

- `com.apple.security.cs.allow-jit` and `com.apple.security.cs.allow-unsigned-executable-memory` are standard V8/Chromium runtime entitlements on macOS Electron apps and are reported separately rather than treated as defects.
- `disable-library-validation` is sometimes required by Electron apps loading third-party unsigned native `.node` addons, though it widens dylib-loading / TCC-inheritance risk when combined with `RunAsNode=ENABLED`, `NODE_OPTIONS=ENABLED`, or missing `EnableEmbeddedAsarIntegrityValidation`.
- Ad-hoc or unsigned GitHub Release builds lack Developer ID Team ID binding and are typically not notarized by Apple Gatekeeper.
- Notably, `ytmdesktop/ytmdesktop v2.1.0` earns grade `A+` on Electron Fuse v1 yet ships completely unsigned (no `LC_CODE_SIGNATURE`).
- Among the 5 signed apps whose main binary omits `disable-library-validation` (or holds only `allow-dyld-environment-variables`) while helpers add it: `AFFiNE`, `Trilium`, and `electron/fiddle` restrict `disable-library-validation` to `Helper (Plugin).app`, whereas `joplin` and `caprine` grant it to all 4 helper bundles (`GPU`, `Plugin`, `Renderer`, and base `Helper`).
- Of the 29 apps with a non-empty main `injectionEntitlements` list, 2 grade-`A` builds (`RocketChat/Rocket.Chat.Electron 4.20.0`, `gitify-app/gitify v8.4.0`) carry `disable-library-validation` while disabling `RunAsNode`/`NODE_OPTIONS` and enabling `EnableEmbeddedAsarIntegrityValidation`, leaving 27/46 (58.7%) with compound exposure.
- Go CLI cross-check (`SIGN-MAC-004`): re-downloaded SHA-256-matched archives offline on Linux and ran `asar-census scan --format json` (zero execution); `bitwarden/clients desktop-v2026.11.2` returned `0` `SIGN-*` findings (`LTZ2PFU5D6`), while `toeverything/AFFiNE v0.27.4` raised `SIGN-MAC-004` (`HIGH`) specifically on `AFFiNE Helper (Plugin)` for adding `com.apple.security.cs.disable-library-validation`.
- Raw JSON (`docs/macos_codesign_2026-12.json`) records every archive's SHA-256, Team ID (if present), slice architectures, main binary flags, and Helper `.app` summaries.

## Per-App Matrix

| Repository | Tag | Electron | Grade | Signed | Runtime | Team ID | Injection Ents (main) | TCC Ents (main) | Helper Gap | Fuses (RunAsNode / NODE_OPTS / AsarInt) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `antares-sql/antares` | `v1.0.0` | `45.3.4` | `F` | ad-hoc | OFF | `-` | disable-library-validation | - | - | ON / ON / OFF |
| `altair-graphql/altair` | `v8.5.15` | `38.3.0` | `F` | yes | ON | `VAK3Y4DX24` | allow-dyld-environment-variables | - | - | ON / ON / OFF |
| `arduino/arduino-ide` | `2.3.11` | `30.1.2` | `F` | yes | ON | `7KT7ZWMCJT` | disable-library-validation | - | - | ON / ON / OFF |
| `Automattic/simplenote-electron` | `v2.27.3` | `34.1.1` | `F` | yes | ON | `PZYM8XX95Q` | allow-dyld-environment-variables, disable-executable-page-protection, disable-library-validation | - | - | ON / ON / OFF |
| `beekeeper-studio/beekeeper-studio` | `v6.3.7` | `44.9.1` | `F` | yes | ON | `7KK583U8H2` | allow-dyld-environment-variables, disable-library-validation | - | - | ON / ON / OFF |
| `buttercup/buttercup-desktop` | `v2.28.1` | `22.3.27` | `F` | yes | ON | `9D8F4J769D` | allow-dyld-environment-variables, disable-library-validation | - | - | OFF / OFF / OFF |
| `CherryHQ/cherry-studio` | `v2.2.11` | `45.8.2` | `F` | yes | ON | `87242QY66T` | allow-dyld-environment-variables, disable-library-validation | apple-events, audio-input, calendars | - | ON / ON / OFF |
| `dbgate/dbgate` | `v7.4.0` | `44.7.2` | `F` | yes | ON | `79WVL87KXQ` | allow-dyld-environment-variables, disable-library-validation | - | - | ON / ON / OFF |
| `emqx/MQTTX` | `v1.14.1` | `39.2.7` | `F` | yes | ON | `26N6HYJLZA` | disable-library-validation | - | - | ON / ON / OFF |
| `ferdium/ferdium-app` | `v7.2.3` | `43.3.0` | `F` | yes | ON | `55E9FPJ93P` | disable-library-validation | apple-events, audio-input, camera | - | ON / ON / ON |
| `ganeshrvel/openmtp` | `v3.3.0` | `18.3.15` | `F` | yes | ON | `6UR4H85SA2` | allow-dyld-environment-variables, disable-library-validation | - | - | ON / ON / OFF |
| `gitify-app/gitify` | `v8.4.0` | `45.8.1` | `A` | yes | ON | `5KD23H9729` | disable-library-validation | - | - | OFF / OFF / ON |
| `headsetapp/headset-electron` | `v4.2.1` | `14.2.9` | `F` | yes | ON | `4BJNEK4V69` | disable-library-validation | - | - | ON / N/A / N/A |
| `Heroic-Games-Launcher/HeroicGamesLauncher` | `v2.22.4` | `43.1.1` | `F` | yes | ON | `DLB2RYLUDX` | disable-library-validation | - | - | ON / ON / OFF |
| `laurent22/joplin` | `v3.7.27` | `42.11.18` | `F` | yes | ON | `A9BXAFS6CT` | allow-dyld-environment-variables | - | +disable-library-validation | ON / ON / OFF |
| `Legcord/Legcord` | `v1.3.1` | `44.9.0` | `B` | yes | ON | `8N66M2567D` | disable-library-validation | audio-input, camera | - | OFF / OFF / OFF |
| `logseq/logseq` | `2.0.4` | `42.11.16` | `F` | yes | ON | `K378MFWK59` | debugger | - | - | ON / ON / OFF |
| `lutzroeder/netron` | `v9.4.1` | `45.8.1` | `F` | yes | ON | `W72HKFW6P5` | disable-library-validation | - | - | ON / ON / OFF |
| `mongodb-js/compass` | `v1.55.0` | `45.8.2` | `F` | yes | ON | `4XWMY46275` | disable-executable-page-protection, disable-library-validation | - | - | ON / ON / OFF |
| `pulsar-edit/pulsar` | `v1.133.1` | `32.3.3` | `F` | yes | ON | `D3KV2P2CZ8` | disable-library-validation | - | - | ON / ON / OFF |
| `RocketChat/Rocket.Chat.Electron` | `4.20.0` | `43.9.2` | `A` | yes | ON | `S6UPZG7ZR3` | disable-library-validation | apple-events, audio-input, camera | - | OFF / OFF / ON |
| `session-foundation/session-desktop` | `v1.19.2` | `40.0.0` | `F` | yes | ON | `SUQ8J2PCT7` | disable-library-validation | audio-input, camera | - | ON / ON / OFF |
| `sindresorhus/caprine` | `v2.61.0` | `29.0.1` | `F` | yes | ON | `YG56YK5RN5` | allow-dyld-environment-variables | audio-input, camera | +disable-library-validation | ON / ON / OFF |
| `trezor/trezor-suite` | `v26.12.1` | `44.11.2` | `D` | yes | ON | `C3P22XVH2C` | allow-dyld-environment-variables | camera | - | OFF / ON / ON |
| `upscayl/upscayl` | `v2.15.0` | `27.3.10` | `F` | yes | ON | `W2T4W74X87` | allow-dyld-environment-variables, debugger, disable-library-validation | apple-events | - | ON / ON / OFF |
| `Vencord/Vesktop` | `v1.7.3` | `45.8.2` | `B` | yes | ON | `N3WUQV79ZX` | allow-dyld-environment-variables, disable-library-validation | audio-input, camera | - | OFF / OFF / OFF |
| `vercel/hyper` | `v3.4.1` | `20.3.6` | `F` | yes | ON | `JW6Y669B67` | disable-library-validation | apple-events, audio-input, camera, addressbook, calendars, location | - | ON / ON / OFF |
| `wavetermdev/waveterm` | `v0.14.5` | `41.1.0` | `F` | yes | ON | `M4LA8V687Y` | disable-library-validation | audio-input, camera, addressbook, calendars, location | - | ON / ON / OFF |
| `wulkano/kap` | `v3.6.0` | `13.6.9` | `F` | yes | ON | `2KEEHXF6R6` | allow-dyld-environment-variables | audio-input, camera | - | ON / N/A / N/A |
| `marktext/marktext` | `v0.24.0` | `45.0.0` | `D` | ad-hoc | OFF | `-` | - | - | - | ON / ON / OFF |
| `viarotel-org/escrcpy` | `v3.3.1` | `42.1.0` | `F` | NO | OFF | `-` | - | - | - | ON / ON / OFF |
| `ytmdesktop/ytmdesktop` | `v2.1.0` | `45.0.0` | `A+` | NO | OFF | `-` | - | - | - | OFF / OFF / ON |
| `balena-io/etcher` | `v2.1.12` | `44.9.1` | `F` | yes | ON | `66H43P8FRG` | - | - | - | ON / ON / OFF |
| `bitwarden/clients` | `desktop-v2026.11.2` | `45.4.1` | `A+` | yes | ON | `LTZ2PFU5D6` | - | - | - | OFF / OFF / ON |
| `electron/fiddle` | `v0.39.0` | `40.8.5` | `F` | yes | ON | `UY52UFTVTM` | - | audio-input, camera, addressbook, calendars, location | +disable-library-validation | OFF / OFF / OFF |
| `Eugeny/tabby` | `v1.0.238` | `43.7.0` | `C` | yes | ON | `V4JSMC46SY` | - | apple-events, audio-input, camera | - | OFF / OFF / OFF |
| `httpie/desktop` | `v2025.2.0` | `21.2.0` | `F` | yes | ON | `8T89SYW982` | - | - | - | ON / ON / OFF |
| `massCodeIO/massCode` | `v6.5.1` | `34.1.1` | `F` | yes | ON | `GCU493MNF8` | - | - | - | ON / ON / OFF |
| `mattermost/desktop` | `v6.4.3` | `45.2.1` | `A+` | yes | ON | `UQ8HT4Q2XM` | - | audio-input, camera | - | OFF / OFF / ON |
| `RSSNext/Folo` | `desktop/v1.19.0` | `44.4.3` | `A+` | yes | ON | `492J8Q67PF` | - | - | - | OFF / OFF / ON |
| `standardnotes/app` | `@standardnotes/desktop@3.203.0` | `35.2.0` | `F` | yes | ON | `HKF9BXSN95` | - | camera | - | ON / ON / OFF |
| `streetwriters/notesnook` | `v3.4.15` | `37.10.3` | `F` | yes | ON | `53CWBG3QUC` | - | - | - | ON / ON / OFF |
| `toeverything/AFFiNE` | `v0.27.4` | `39.8.10` | `A+` | yes | ON | `73YMMDVT2M` | - | audio-input, camera, location | +disable-library-validation | OFF / OFF / ON |
| `triliumnext/Trilium` | `v0.108.1` | `45.4.1` | `A+` | yes | ON | `6549K3VGX9` | - | audio-input, camera, location | +disable-library-validation | OFF / OFF / ON |
| `usebruno/bruno` | `v4.4.0` | `43.8.4` | `F` | yes | ON | `W7LPPWA48L` | - | - | - | ON / ON / OFF |
| `VSCodium/vscodium` | `1.143.17232` | `43.7.7` | `F` | yes | ON | `VC39D2VNQ7` | - | apple-events, audio-input, camera | - | ON / ON / OFF |
