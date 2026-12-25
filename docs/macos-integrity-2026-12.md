# macOS Electron Mach-O Fuse, `CVE-2026-70597` & `Info.plist` Integrity Audit (46 Apps)

Offline audit of **46 official macOS `.zip` release bundles** executed on **`2026-12-25`** with `asar-census` and Python `plistlib` (zero downloaded binaries executed; every archive SHA-256 hashed and deleted immediately after scanning). This dataset directly evaluates macOS-enforced Electron Fuse v1 settings and `Contents/Info.plist` `ElectronAsarIntegrity` SHA-256 header digests.

## Aggregate Findings

| Check | Count / Applicable | Share |
|---|---:|---:|
| `RunAsNode` **ENABLED** | 32 / 46 | 69.6% |
| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | 10 / 44 | 22.7% |
| `OnlyLoadAppFromAsar` **ENABLED** | 14 / 44 | 31.8% |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**`CVE-2026-70597` affected**) | 19 / 46 | 41.3% |
| `Info.plist` uses binary `bplist00` format | 0 / 46 | 0.0% |
| `Info.plist` has `ElectronAsarIntegrity` (among integrity-enabled apps) | 10 / 10 | 100.0% |
| `ElectronAsarIntegrity` hash matches `app.asar` header SHA-256 | 10 / 10 | 100.0% |
| macOS vs Linux Fuse v1 mismatch (when Linux build also audited) | 1 | — |
| Grade `A+` (exec/debug off + ASAR integrity + cookie enc + patched Electron) | 6 / 46 | 13.0% |

## Per-App macOS Matrix

| Repository | Grade | Electron | `CVE-2026-70597` | `RunAsNode` | `AsarInt` | `OnlyAsar` | `Info.plist` | Hash Match | `ASAR-009` | Linux Parity Diff |
|---|---|---|---|---|---|---|---|---|---|---|
| [`altair-graphql/altair`](https://github.com/altair-graphql/altair) | **`F`** | `38.3.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`antares-sql/antares`](https://github.com/antares-sql/antares) | **`F`** | `45.3.4` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`arduino/arduino-ide`](https://github.com/arduino/arduino-ide) | **`F`** | `30.1.2` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (`default_app.asar` only) | — | 0 | — |
| [`Automattic/simplenote-electron`](https://github.com/Automattic/simplenote-electron) | **`F`** | `34.1.1` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | **`F`** | `44.9.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`beekeeper-studio/beekeeper-studio`](https://github.com/beekeeper-studio/beekeeper-studio) | **`F`** | `44.9.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`bitwarden/clients`](https://github.com/bitwarden/clients) | **`A+`** | `45.4.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`buttercup/buttercup-desktop`](https://github.com/buttercup/buttercup-desktop) | **`F`** | `22.3.27` | **YES** | DISABLED | DISABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`CherryHQ/cherry-studio`](https://github.com/CherryHQ/cherry-studio) | **`F`** | `45.8.2` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`dbgate/dbgate`](https://github.com/dbgate/dbgate) | **`F`** | `44.7.2` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`electron/fiddle`](https://github.com/electron/fiddle) | **`F`** | `40.8.5` | **YES** | DISABLED | DISABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`emqx/MQTTX`](https://github.com/emqx/MQTTX) | **`F`** | `39.2.7` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`Eugeny/tabby`](https://github.com/Eugeny/tabby) | **`C`** | `43.7.0` | no | DISABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | **`F`** | `43.3.0` | no | ENABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`ganeshrvel/openmtp`](https://github.com/ganeshrvel/openmtp) | **`F`** | `18.3.15` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`gitify-app/gitify`](https://github.com/gitify-app/gitify) | **`A`** | `45.8.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`headsetapp/headset-electron`](https://github.com/headsetapp/headset-electron) | **`F`** | `14.2.9` | **YES** | ENABLED | N/A | N/A | `xml` (key) | YES | 0 | — |
| [`Heroic-Games-Launcher/HeroicGamesLauncher`](https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher) | **`F`** | `43.1.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`httpie/desktop`](https://github.com/httpie/desktop) | **`F`** | `21.2.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`laurent22/joplin`](https://github.com/laurent22/joplin) | **`F`** | `42.11.18` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`Legcord/Legcord`](https://github.com/Legcord/Legcord) | **`B`** | `44.9.0` | no | DISABLED | DISABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`logseq/logseq`](https://github.com/logseq/logseq) | **`F`** | `42.11.16` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`lutzroeder/netron`](https://github.com/lutzroeder/netron) | **`F`** | `45.8.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`marktext/marktext`](https://github.com/marktext/marktext) | **`D`** | `45.0.0` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`massCodeIO/massCode`](https://github.com/massCodeIO/massCode) | **`F`** | `34.1.1` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`mattermost/desktop`](https://github.com/mattermost/desktop) | **`A+`** | `45.2.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | `EnableEmbeddedAsarIntegrityValidation` |
| [`mongodb-js/compass`](https://github.com/mongodb-js/compass) | **`F`** | `45.8.2` | no | ENABLED | DISABLED | DISABLED | `xml` (`default_app.asar` only) | — | 0 | — |
| [`pulsar-edit/pulsar`](https://github.com/pulsar-edit/pulsar) | **`F`** | `32.3.3` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`RocketChat/Rocket.Chat.Electron`](https://github.com/RocketChat/Rocket.Chat.Electron) | **`A`** | `43.9.2` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`RSSNext/Folo`](https://github.com/RSSNext/Folo) | **`A+`** | `44.4.3` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`session-foundation/session-desktop`](https://github.com/session-foundation/session-desktop) | **`F`** | `40.0.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`sindresorhus/caprine`](https://github.com/sindresorhus/caprine) | **`F`** | `29.0.1` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`standardnotes/app`](https://github.com/standardnotes/app) | **`F`** | `35.2.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`streetwriters/notesnook`](https://github.com/streetwriters/notesnook) | **`F`** | `37.10.3` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | **`A+`** | `39.8.10` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`trezor/trezor-suite`](https://github.com/trezor/trezor-suite) | **`D`** | `44.11.2` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`triliumnext/Trilium`](https://github.com/triliumnext/Trilium) | **`A+`** | `45.4.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`upscayl/upscayl`](https://github.com/upscayl/upscayl) | **`F`** | `27.3.10` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`usebruno/bruno`](https://github.com/usebruno/bruno) | **`F`** | `43.8.4` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`Vencord/Vesktop`](https://github.com/Vencord/Vesktop) | **`B`** | `45.8.2` | no | DISABLED | DISABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`vercel/hyper`](https://github.com/vercel/hyper) | **`F`** | `20.3.6` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`viarotel-org/escrcpy`](https://github.com/viarotel-org/escrcpy) | **`F`** | `42.1.0` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | **`F`** | `43.7.7` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | — | 0 | — |
| [`wavetermdev/waveterm`](https://github.com/wavetermdev/waveterm) | **`F`** | `41.1.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`wulkano/kap`](https://github.com/wulkano/kap) | **`F`** | `13.6.9` | **YES** | ENABLED | N/A | N/A | `xml` (key) | YES | 0 | — |
| [`ytmdesktop/ytmdesktop`](https://github.com/ytmdesktop/ytmdesktop) | **`A+`** | `45.0.0` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |

## Notes

- **`arduino/arduino-ide 2.3.11`** ships `ElectronAsarIntegrity` containing only `Resources/default_app.asar` rather than `Resources/app.asar` (`EnableEmbeddedAsarIntegrityValidation=DISABLED`).
- **`arduino/arduino-ide 2.3.11`** ships an unpacked `Resources/app/` tree rather than `app.asar` (`Hash Match: —`).
- **`mattermost/desktop v6.4.3`** differs between Linux and macOS (`EnableEmbeddedAsarIntegrityValidation`): macOS sets `EnableEmbeddedAsarIntegrityValidation=ENABLED`, `OnlyLoadAppFromAsar=ENABLED` (grade `A+`). Linux-only Electron audits undercount macOS-enforced hardening.
- **`mongodb-js/compass v1.55.0`** ships `ElectronAsarIntegrity` containing only `Resources/default_app.asar` rather than `Resources/app.asar` (`EnableEmbeddedAsarIntegrityValidation=DISABLED`).
- **`VSCodium/vscodium 1.143.17232`** ships an unpacked `Resources/app/` tree rather than `app.asar` (`Hash Match: —`).

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/audit_macos_integrity.py --bin /tmp/asar-census
```
