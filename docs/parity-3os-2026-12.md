# 3-OS Electron Fuse v1 Parity Audit (Linux × macOS × Windows, 24 Apps)

Offline cross-platform audit executed on **`2026-12-25`** comparing official Linux (`.tar.gz`/`.deb`/`.AppImage`), macOS (`.zip`), and Windows (`.zip`/NSIS `.exe` unpacked via `7z`, never executed) releases with `asar-census`. Every archive was SHA-256 hashed and deleted immediately after scanning.

## Aggregate Findings

| Metric | Count | Share |
|---|---:|---:|
| Apps audited across all 3 OSes (Linux + macOS + Windows) | 24 | 100.0% |
| Identical release tag across all 3 OSes | 23 / 24 | 95.8% |
| Identical Fuse v1 posture across all 3 OSes (6 core fuses) | 23 / 24 | 95.8% |
| Apps with **cross-OS Fuse v1 divergence** | **1 / 24** | **4.2%** |

## Per-App 3-OS Matrix

| Repository | Tags (L / M / W) | Grades (L / M / W) | `AsarInt` (L / M / W) | `OnlyAsar` (L / M / W) | `RunAsNode` (L / M / W) | Divergent Fuses |
|---|---|---|---|---|---|---|
| [`mattermost/desktop`](https://github.com/mattermost/desktop) | `v6.4.3` | `B` / `A+` / `B` | **OFF / ON / OFF** | ON / ON / ON | OFF / OFF / OFF | `EnableEmbeddedAsarIntegrityValidation` |
| [`antares-sql/antares`](https://github.com/antares-sql/antares) | `v1.0.0` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`arduino/arduino-ide`](https://github.com/arduino/arduino-ide) | `2.3.11` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`Automattic/simplenote-electron`](https://github.com/Automattic/simplenote-electron) | `v2.27.3` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | `v2.1.12` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`beekeeper-studio/beekeeper-studio`](https://github.com/beekeeper-studio/beekeeper-studio) | `v6.3.6` / `v6.3.7` / `v6.3.7` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`CherryHQ/cherry-studio`](https://github.com/CherryHQ/cherry-studio) | `v2.2.11` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`dbgate/dbgate`](https://github.com/dbgate/dbgate) | `v7.4.0` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`emqx/MQTTX`](https://github.com/emqx/MQTTX) | `v1.14.1` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`Eugeny/tabby`](https://github.com/Eugeny/tabby) | `v1.0.238` | `C` / `C` / `C` | OFF / OFF / OFF | OFF / OFF / OFF | OFF / OFF / OFF | — |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | `v7.2.3` | `F` / `F` / `F` | ON / ON / ON | ON / ON / ON | ON / ON / ON | — |
| [`gitify-app/gitify`](https://github.com/gitify-app/gitify) | `v8.4.0` | `A` / `A` / `A` | ON / ON / ON | ON / ON / ON | OFF / OFF / OFF | — |
| [`Legcord/Legcord`](https://github.com/Legcord/Legcord) | `v1.3.1` | `B` / `B` / `B` | OFF / OFF / OFF | ON / ON / ON | OFF / OFF / OFF | — |
| [`logseq/logseq`](https://github.com/logseq/logseq) | `2.0.4` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`marktext/marktext`](https://github.com/marktext/marktext) | `v0.24.0` | `D` / `D` / `D` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`mongodb-js/compass`](https://github.com/mongodb-js/compass) | `v1.55.0` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`pulsar-edit/pulsar`](https://github.com/pulsar-edit/pulsar) | `v1.133.1` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`RocketChat/Rocket.Chat.Electron`](https://github.com/RocketChat/Rocket.Chat.Electron) | `4.20.0` | `A` / `A` / `A` | ON / ON / ON | ON / ON / ON | OFF / OFF / OFF | — |
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | `v0.27.4` | `A+` / `A+` / `A+` | ON / ON / ON | ON / ON / ON | OFF / OFF / OFF | — |
| [`triliumnext/Trilium`](https://github.com/triliumnext/Trilium) | `v0.108.1` | `A+` / `A+` / `A+` | ON / ON / ON | ON / ON / ON | OFF / OFF / OFF | — |
| [`upscayl/upscayl`](https://github.com/upscayl/upscayl) | `v2.15.0` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | `1.143.17232` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`wavetermdev/waveterm`](https://github.com/wavetermdev/waveterm) | `v0.14.5` | `F` / `F` / `F` | OFF / OFF / OFF | OFF / OFF / OFF | ON / ON / ON | — |
| [`ytmdesktop/ytmdesktop`](https://github.com/ytmdesktop/ytmdesktop) | `v2.1.0` | `A+` / `A+` / `A+` | ON / ON / ON | ON / ON / ON | OFF / OFF / OFF | — |

## Notable Cross-OS Divergences

- **`mattermost/desktop`** (`EnableEmbeddedAsarIntegrityValidation`): Linux=`v6.4.3` (grade `B`), macOS=`v6.4.3` (grade `A+`), Windows=`v6.4.3` (grade `B`).

## Runtime Version Notes

- **`upscayl/upscayl`**: Linux=`27.3.10`, macOS=`27.3.10`, Windows=`27.3.11`.

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/audit_3os_parity.py --bin /tmp/asar-census
```
