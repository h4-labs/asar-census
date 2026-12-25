# macOS Electron Mach-O Fuse, `CVE-2026-70597` & `Info.plist` Integrity Audit (29 Apps)

Offline audit of **29 official macOS `.zip` release bundles** executed on **`2026-12-25`** with `asar-census` and Python `plistlib` (zero downloaded binaries executed; every archive SHA-256 hashed and deleted immediately after scanning). This dataset directly evaluates macOS-enforced Electron Fuse v1 settings and `Contents/Info.plist` `ElectronAsarIntegrity` SHA-256 header digests.

## Aggregate Findings

| Check | Count / Applicable | Share |
|---|---:|---:|
| `RunAsNode` **ENABLED** | 19 / 29 | 65.5% |
| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | 9 / 28 | 32.1% |
| `OnlyLoadAppFromAsar` **ENABLED** | 10 / 28 | 35.7% |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**`CVE-2026-70597` affected**) | 8 / 29 | 27.6% |
| `Info.plist` uses binary `bplist00` format | 0 / 29 | 0.0% |
| `Info.plist` has `ElectronAsarIntegrity` (among integrity-enabled apps) | 9 / 9 | 100.0% |
| `ElectronAsarIntegrity` hash matches `app.asar` header SHA-256 | 9 / 9 | 100.0% |
| macOS vs Linux Fuse v1 mismatch (when Linux build also audited) | 1 | — |
| Grade `A+` (exec/debug off + ASAR integrity + cookie enc + patched Electron) | 5 / 29 | 17.2% |

## Per-App macOS Matrix

| Repository | Grade | Electron | `CVE-2026-70597` | `RunAsNode` | `AsarInt` | `OnlyAsar` | `Info.plist` | Hash Match | `ASAR-009` | Linux Parity Diff |
|---|---|---|---|---|---|---|---|---|---|---|
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | **`F`** | `44.9.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`beekeeper-studio/beekeeper-studio`](https://github.com/beekeeper-studio/beekeeper-studio) | **`F`** | `44.9.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`bitwarden/clients`](https://github.com/bitwarden/clients) | **`A+`** | `45.4.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`CherryHQ/cherry-studio`](https://github.com/CherryHQ/cherry-studio) | **`F`** | `45.8.2` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`dbgate/dbgate`](https://github.com/dbgate/dbgate) | **`F`** | `44.7.2` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`electron/fiddle`](https://github.com/electron/fiddle) | **`F`** | `40.8.5` | **YES** | DISABLED | DISABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`Eugeny/tabby`](https://github.com/Eugeny/tabby) | **`C`** | `43.7.0` | no | DISABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | **`F`** | `43.3.0` | no | ENABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`gitify-app/gitify`](https://github.com/gitify-app/gitify) | **`A`** | `45.8.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`Heroic-Games-Launcher/HeroicGamesLauncher`](https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher) | **`F`** | `43.1.1` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`httpie/desktop`](https://github.com/httpie/desktop) | **`F`** | `21.2.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`laurent22/joplin`](https://github.com/laurent22/joplin) | **`F`** | `42.11.18` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`logseq/logseq`](https://github.com/logseq/logseq) | **`F`** | `42.11.16` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`marktext/marktext`](https://github.com/marktext/marktext) | **`D`** | `45.0.0` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`mattermost/desktop`](https://github.com/mattermost/desktop) | **`A+`** | `45.2.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | `EnableEmbeddedAsarIntegrityValidation` |
| [`mongodb-js/compass`](https://github.com/mongodb-js/compass) | **`F`** | `45.8.2` | no | ENABLED | DISABLED | DISABLED | `xml` (`default_app.asar` only) | — | 0 | — |
| [`RocketChat/Rocket.Chat.Electron`](https://github.com/RocketChat/Rocket.Chat.Electron) | **`A`** | `43.9.2` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`session-foundation/session-desktop`](https://github.com/session-foundation/session-desktop) | **`F`** | `40.0.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`sindresorhus/caprine`](https://github.com/sindresorhus/caprine) | **`F`** | `29.0.1` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`standardnotes/app`](https://github.com/standardnotes/app) | **`F`** | `35.2.0` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`streetwriters/notesnook`](https://github.com/streetwriters/notesnook) | **`F`** | `37.10.3` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | **`A+`** | `39.8.10` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`trezor/trezor-suite`](https://github.com/trezor/trezor-suite) | **`D`** | `44.11.2` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`triliumnext/Trilium`](https://github.com/triliumnext/Trilium) | **`A+`** | `45.4.1` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |
| [`usebruno/bruno`](https://github.com/usebruno/bruno) | **`F`** | `43.8.4` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`vercel/hyper`](https://github.com/vercel/hyper) | **`F`** | `20.3.6` | **YES** | ENABLED | DISABLED | DISABLED | `xml` (key) | YES | 0 | — |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | **`F`** | `43.7.7` | no | ENABLED | DISABLED | DISABLED | `xml` (key) | — | 0 | — |
| [`wulkano/kap`](https://github.com/wulkano/kap) | **`F`** | `13.6.9` | **YES** | ENABLED | N/A | N/A | `xml` (key) | YES | 0 | — |
| [`ytmdesktop/ytmdesktop`](https://github.com/ytmdesktop/ytmdesktop) | **`A+`** | `45.0.0` | no | DISABLED | ENABLED | ENABLED | `xml` (key) | YES | 0 | — |

## Notes

- **`mattermost/desktop v6.4.3`** disables `EnableEmbeddedAsarIntegrityValidation` on Linux yet **enables** it (with `OnlyLoadAppFromAsar=ENABLED` and a matching `Info.plist` SHA-256 hash) on macOS — demonstrating why Linux-only Electron audits undercount macOS-enforced hardening.
- **`mongodb-js/compass v1.55.0`** ships `ElectronAsarIntegrity` containing only Electron's stock `Resources/default_app.asar` entry rather than `Resources/app.asar` (`EnableEmbeddedAsarIntegrityValidation=DISABLED`, so macOS does not enforce it at launch).
- **`VSCodium/vscodium 1.143.17232`** ships an unpacked `Resources/app/` tree rather than `app.asar` (`Hash Match: —`).

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/audit_macos_integrity.py --bin /tmp/asar-census
```
