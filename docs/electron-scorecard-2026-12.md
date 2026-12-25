# 2026 Open-Source Electron Fuse & ASAR Hardening Scorecard (67 Apps)

Reproducible offline audit of official public GitHub Release archives (`.tar.gz`, `.zip`, and Type-2 `.AppImage` extracted via ELF64/SquashFS v4.0 `unsquashfs`) for **67 widely used open-source Electron desktop apps**, updated **`2026-12-23`** using `asar-census` (`CGO_ENABLED=0`, zero network during scanning, **zero downloaded binaries executed**). Each archive's full SHA-256 digest is recorded in [`electron_scorecard_2026-12-23.json`](electron_scorecard_2026-12-23.json) and [`electron_scorecard_2026-12-23.csv`](electron_scorecard_2026-12-23.csv), and browsable in the [interactive explorer](https://h4-labs.github.io/asar-census/).

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/run_scorecard.py --bin /tmp/asar-census --max-apps 30 --out docs/electron_scorecard_2026-12-23.json
python3 scripts/expand_scorecard.py --bin /tmp/asar-census --scorecard docs/electron_scorecard_2026-12-23.json --target-total 70
python3 scripts/build_scorecard_site.py
```

## Aggregate Findings (`67 / 67` Fuse Wires Decoded — 100%)

| Fuse / Check | Count | Share |
|---|---:|---:|
| `RunAsNode` **ENABLED** | 47 / 67 | 70.1% |
| `EnableNodeOptionsEnvironmentVariable` **ENABLED** | 45 / 67 | 67.2% |
| `EnableNodeCliInspectArguments` **ENABLED** | 44 / 67 | 65.7% |
| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | 8 / 67 | 11.9% |
| `OnlyLoadAppFromAsar` **ENABLED** | 15 / 67 | 22.4% |
| `EnableCookieEncryption` **ENABLED** | 10 / 67 | 14.9% |
| `GrantFileProtocolExtraPrivileges` **ENABLED** | 51 / 67 | 76.1% |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (all platforms) | 21 / 67 | 31.3% |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**macOS builds** — `CVE-2026-70597`) | 8 / 67 | 11.9% |
| **Fully hardened** (exec/debug disabled + both ASAR integrity fuses enabled) | **6 / 67** | **9.0%** |
| **Fully hardened + cookie encryption** | **4 / 67** | **6.0%** |

**Deterministic Fuse Grade distribution (`asar-census badge`):** `A+`: 4 · `A`: 2 · `B`: 6 · `C`: 5 · `D`: 3 · `F`: 47

### Cohort Sensitivity Check (Active / Patched Builds Only)

| Cohort | `n` | `RunAsNode` ON | `NODE_OPTIONS` ON | `--inspect` ON | `AsarIntegrity` ON | Fully Hardened |
|---|---:|---:|---:|---:|---:|---:|
| All audited releases | 67 | 47/67 (70.1%) | 45/67 (67.2%) | 44/67 (65.7%) | 8/67 (11.9%) | **6/67 (9.0%)** |
| 2026 releases only | 57 | 37/57 (64.9%) | 38/57 (66.7%) | 37/57 (64.9%) | 8/57 (14.0%) | **6/57 (10.5%)** |
| Patched Electron only (`>= 39.8.8 / 40.9.0 / 41.2.1`) | 46 | 27/46 (58.7%) | 29/46 (63.0%) | 28/46 (60.9%) | 8/46 (17.4%) | **6/46 (13.0%)** |

*(Older Electron 12–27 builds predate later Fuse v1 slots and therefore show `N/A` for slots introduced in newer Electron majors.)*

## Per-App Fuse Matrix

| Repository | Grade | Release | Platform | Electron | `RunAsNode` | `NODE_OPTIONS` | `--inspect` | `AsarIntegrity` | `OnlyLoadFromAsar` | `CookieEnc` |
|---|---|---|---|---|---|---|---|---|---|---|
| [`bitwarden/clients`](https://github.com/bitwarden/clients) | **`A+`** | `desktop-v2026.11.2` | macos | `45.4.1` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`httptoolkit/httptoolkit-desktop`](https://github.com/httptoolkit/httptoolkit-desktop) | **`A+`** | `v1.28.0` | linux | `42.11.16` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | **`A+`** | `v0.27.4` | linux | `39.8.10` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`triliumnext/Trilium`](https://github.com/triliumnext/Trilium) | **`A+`** | `v0.108.1` | linux | `45.4.1` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`mifi/lossless-cut`](https://github.com/mifi/lossless-cut) | **`A`** | `v3.70.2` | linux | `42.11.15` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | DISABLED |
| [`RocketChat/Rocket.Chat.Electron`](https://github.com/RocketChat/Rocket.Chat.Electron) | **`A`** | `4.20.0` | linux | `43.9.2` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | DISABLED |
| [`agalwood/Motrix`](https://github.com/agalwood/Motrix) | **`B`** | `v2.7.2` | windows | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`deltachat/deltachat-desktop`](https://github.com/deltachat/deltachat-desktop) | **`B`** | `v2.73.1` | linux | `45.8.1` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`jgraph/drawio-desktop`](https://github.com/jgraph/drawio-desktop) | **`B`** | `v33.0.6` | windows | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED |
| [`Legcord/Legcord`](https://github.com/Legcord/Legcord) | **`B`** | `v1.3.1` | linux | `44.9.0` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`mattermost/desktop`](https://github.com/mattermost/desktop) | **`B`** | `v6.4.3` | linux | `45.2.1` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED |
| [`SpacingBat3/WebCord`](https://github.com/SpacingBat3/WebCord) | **`B`** | `v5.0.3` | windows | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED |
| [`actualbudget/actual`](https://github.com/actualbudget/actual) | **`C`** | `v26.12.0` | linux | `43.8.1` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`containers/podman-desktop`](https://github.com/containers/podman-desktop) | **`C`** | `v1.31.0` | linux | `45.3.2` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`Eugeny/tabby`](https://github.com/Eugeny/tabby) | **`C`** | `v1.0.238` | linux | `43.7.0` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`obsidianmd/obsidian-releases`](https://github.com/obsidianmd/obsidian-releases) | **`C`** | `v1.16.2` | linux | `45.3.4` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED |
| [`Zettlr/Zettlr`](https://github.com/Zettlr/Zettlr) | **`C`** | `v4.11.1` | linux | `44.12.0` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED |
| [`marktext/marktext`](https://github.com/marktext/marktext) | **`D`** | `v0.24.0` | linux | `45.0.0` | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`redis/RedisInsight`](https://github.com/redis/RedisInsight) | **`D`** | `3.12.0` | linux | `43.9.1` | DISABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`trezor/trezor-suite`](https://github.com/trezor/trezor-suite) | **`D`** | `v26.12.1` | macos | `44.11.2` | DISABLED | ENABLED | ENABLED | ENABLED | ENABLED | ENABLED |
| [`anyproto/anytype-ts`](https://github.com/anyproto/anytype-ts) | **`F`** | `v0.58.0` | macos | `45.5.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`arduino/arduino-ide`](https://github.com/arduino/arduino-ide) | **`F`** | `2.3.11` | linux | **`30.1.2`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Automattic/simplenote-electron`](https://github.com/Automattic/simplenote-electron) | **`F`** | `v2.27.3` | linux | **`34.1.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | **`F`** | `v2.1.12` | linux | `44.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`beekeeper-studio/beekeeper-studio`](https://github.com/beekeeper-studio/beekeeper-studio) | **`F`** | `v6.3.6` | linux | `44.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`BoostIO/BoostNote.next`](https://github.com/BoostIO/BoostNote.next) | **`F`** | `v0.23.1` | linux | **`12.2.3`**\* | ENABLED | N/A | N/A | N/A | N/A | N/A |
| [`chaiNNer-org/chaiNNer`](https://github.com/chaiNNer-org/chaiNNer) | **`F`** | `v0.26.1` | linux | `43.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`CherryHQ/cherry-studio`](https://github.com/CherryHQ/cherry-studio) | **`F`** | `v2.2.11` | linux | `45.8.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`dbgate/dbgate`](https://github.com/dbgate/dbgate) | **`F`** | `v7.4.0` | linux | `44.7.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`electerm/electerm`](https://github.com/electerm/electerm) | **`F`** | `v6.8.6` | linux | **`22.3.27`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`electron/fiddle`](https://github.com/electron/fiddle) | **`F`** | `v0.39.0` | macos | **`40.8.5`**\* | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`Fabio286/antares`](https://github.com/Fabio286/antares) | **`F`** | `v1.0.0` | macos | `45.3.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | **`F`** | `v7.2.3` | linux | `43.3.0` | ENABLED | ENABLED | ENABLED | ENABLED | ENABLED | DISABLED |
| [`Foundry376/Mailspring`](https://github.com/Foundry376/Mailspring) | **`F`** | `2.0.3` | linux | `45.6.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Heroic-Games-Launcher/HeroicGamesLauncher`](https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher) | **`F`** | `v2.22.4` | macos | `43.1.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`httpie/desktop`](https://github.com/httpie/desktop) | **`F`** | `v2025.2.0` | macos | **`21.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`jeffvli/feishin`](https://github.com/jeffvli/feishin) | **`F`** | `v1.17.0` | windows | `43.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`jitsi/jitsi-meet-electron`](https://github.com/jitsi/jitsi-meet-electron) | **`F`** | `v2026.12.1` | linux | `45.5.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`johannesjo/super-productivity`](https://github.com/johannesjo/super-productivity) | **`F`** | `v20.4.0` | linux | `44.10.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`kubernetes-sigs/headlamp`](https://github.com/kubernetes-sigs/headlamp) | **`F`** | `v0.47.0` | linux | `43.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`laurent22/joplin`](https://github.com/laurent22/joplin) | **`F`** | `v3.7.27` | macos | `42.11.18` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`logseq/logseq`](https://github.com/logseq/logseq) | **`F`** | `2.0.4` | linux | `42.11.16` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`lutzroeder/netron`](https://github.com/lutzroeder/netron) | **`F`** | `v9.4.1` | macos | `45.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`microsoft/azuredatastudio`](https://github.com/microsoft/azuredatastudio) | **`F`** | `final` | linux | **`30.5.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`minbrowser/min`](https://github.com/minbrowser/min) | **`F`** | `v1.35.8` | windows | `45.3.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mockoon/mockoon`](https://github.com/mockoon/mockoon) | **`F`** | `v9.12.0` | linux | `45.8.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mongodb-js/compass`](https://github.com/mongodb-js/compass) | **`F`** | `v1.55.0` | linux | `45.8.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`MuhammedKalkan/OpenLens`](https://github.com/MuhammedKalkan/OpenLens) | **`F`** | `v6.5.2-366` | linux | **`22.3.3`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`pear-devs/pear-desktop`](https://github.com/pear-devs/pear-desktop) | **`F`** | `v3.12.1` | linux | `45.3.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`qishibo/AnotherRedisDesktopManager`](https://github.com/qishibo/AnotherRedisDesktopManager) | **`F`** | `v1.7.6` | windows | **`12.2.3`**\* | ENABLED | N/A | N/A | N/A | N/A | N/A |
| [`ramboxapp/community-edition`](https://github.com/ramboxapp/community-edition) | **`F`** | `0.8.0` | linux | **`13.6.3`**\* | ENABLED | N/A | N/A | N/A | N/A | DISABLED |
| [`SchildiChat/schildichat-desktop`](https://github.com/SchildiChat/schildichat-desktop) | **`F`** | `v1.11.36-sc.3` | linux | **`25.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`session-foundation/session-desktop`](https://github.com/session-foundation/session-desktop) | **`F`** | `v1.19.2` | macos | **`40.0.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`shiftkey/desktop`](https://github.com/shiftkey/desktop) | **`F`** | `release-3.4.13-linux1` | linux | **`32.3.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`sindresorhus/caprine`](https://github.com/sindresorhus/caprine) | **`F`** | `v2.61.0` | macos | **`29.0.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`siyuan-note/siyuan`](https://github.com/siyuan-note/siyuan) | **`F`** | `v3.9.0` | linux | `44.11.5` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`sqlectron/sqlectron-gui`](https://github.com/sqlectron/sqlectron-gui) | **`F`** | `v1.39.0` | linux | **`24.8.8`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`standardnotes/app`](https://github.com/standardnotes/app) | **`F`** | `@standardnotes/desktop@3.203.0` | macos | **`35.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`streetwriters/notesnook`](https://github.com/streetwriters/notesnook) | **`F`** | `v3.4.15` | macos | **`37.10.3`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`upscayl/upscayl`](https://github.com/upscayl/upscayl) | **`F`** | `v2.15.0` | linux | **`27.3.10`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`usebruno/bruno`](https://github.com/usebruno/bruno) | **`F`** | `v4.4.0` | windows | `43.8.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`vercel/hyper`](https://github.com/vercel/hyper) | **`F`** | `v3.4.1` | macos | **`20.3.6`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Voxelum/x-minecraft-launcher`](https://github.com/Voxelum/x-minecraft-launcher) | **`F`** | `v0.77.3` | linux | `43.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | **`F`** | `1.143.17232` | linux | `43.7.7` | ENABLED\*\* | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`wavetermdev/waveterm`](https://github.com/wavetermdev/waveterm) | **`F`** | `v0.14.5` | linux | **`41.1.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`wulkano/kap`](https://github.com/wulkano/kap) | **`F`** | `v3.6.0` | macos | **`13.6.9`**\* | ENABLED | N/A | N/A | N/A | N/A | DISABLED |
| [`zulip/zulip-desktop`](https://github.com/zulip/zulip-desktop) | **`F`** | `v5.14.3` | linux | `45.4.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |

\* Electron version precedes `CVE-2026-70597` fixes (`39.8.8`, `40.9.0`, `41.2.1` — macOS TOCTOU race in parent signature verification for `ELECTRON_RUN_AS_NODE` / `NODE_OPTIONS` fuses). Non-macOS builds below `39.8.8` are flagged as EOL Electron branches, not for the macOS-specific advisory itself.  
\*\* `VSCodium` intentionally keeps `RunAsNode` enabled for its Node.js extension host architecture.

## Notable Highlights & Caveats

- **Only 6 of 67 apps (9.0%)** disabled all three Node execution/debug fuses *and* enabled both ASAR integrity fuses: `bitwarden/clients`, `httptoolkit/httptoolkit-desktop`, `mifi/lossless-cut`, `RocketChat/Rocket.Chat.Electron`, `toeverything/AFFiNE`, `triliumnext/Trilium`.
- **Only 4 of 67 (6.0%)** also enabled `EnableCookieEncryption`: `bitwarden/clients`, `httptoolkit/httptoolkit-desktop`, `toeverything/AFFiNE`, `triliumnext/Trilium`.
- **Partial hardening example:** `trezor/trezor-suite v26.12.1` disabled `RunAsNode` and enabled `AsarIntegrity`, `OnlyLoadAppFromAsar`, and `CookieEncryption`, yet kept `NODE_OPTIONS` and `--inspect` enabled.
- **8 macOS release builds** ship Electron versions prior to the `CVE-2026-70597` patches: `electron/fiddle` (`40.8.5`), `httpie/desktop` (`21.2.0`), `session-foundation/session-desktop` (`40.0.0`), `sindresorhus/caprine` (`29.0.1`), `standardnotes/app` (`35.2.0`), `streetwriters/notesnook` (`37.10.3`), `vercel/hyper` (`20.3.6`), `wulkano/kap` (`13.6.9`).
- **`ASAR-*` static regex counts stay in raw JSON only** (not ranked here) because minified bundles require manual review.
- **Build-time fuses are public release metadata**, not private exploits. No unsolicited public issues were auto-filed.
