# 2026 Open-Source Electron Fuse & ASAR Hardening Scorecard (133 Apps)

Reproducible offline audit of official public GitHub Release archives (`.tar.gz`, `.zip`, `.deb`, and Type-2 `.AppImage` extracted via ELF64/SquashFS v4.0 `unsquashfs`) for **133 open-source Electron desktop apps** (`105` Linux, `20` macOS, `8` Windows), updated **`2026-12-25`** using `asar-census` (`CGO_ENABLED=0`, zero network during scanning, **zero downloaded binaries executed**). Each archive's full SHA-256 digest is recorded in [`electron_scorecard_2026-12-23.json`](electron_scorecard_2026-12-23.json) and [`electron_scorecard_2026-12-23.csv`](electron_scorecard_2026-12-23.csv), and browsable in the [interactive explorer](https://h4-labs.github.io/asar-census/).

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/run_scorecard.py --bin /tmp/asar-census --max-apps 30 --out docs/electron_scorecard_2026-12-23.json
python3 scripts/expand_scorecard.py --bin /tmp/asar-census --scorecard docs/electron_scorecard_2026-12-23.json --target-total 133
python3 scripts/build_scorecard_site.py
python3 scripts/build_scorecard_md.py
```

## Aggregate Findings (`133 / 133` Fuse Wires Decoded — Applicable Non-`N/A` Denominators)

| Fuse / Check | Enabled / Applicable | Share of Applicable | `N/A` (Older ABI) |
|---|---:|---:|---:|
| `RunAsNode` **ENABLED** | 102 / 133 | 76.7% | 0 |
| `EnableNodeOptionsEnvironmentVariable` **ENABLED** | 97 / 128 | 75.8% | 5 |
| `EnableNodeCliInspectArguments` **ENABLED** | 97 / 128 | 75.8% | 5 |
| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | 17 / 128 | 13.3% | 5 |
| `OnlyLoadAppFromAsar` **ENABLED** | 24 / 128 | 18.8% | 5 |
| `EnableCookieEncryption` **ENABLED** | 18 / 130 | 13.8% | 3 |
| `GrantFileProtocolExtraPrivileges` **ENABLED** | 102 / 112 | 91.1% | 21 |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**macOS builds** — `CVE-2026-70597`) | 10 / 20 macOS | 50.0% | — |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (non-macOS EOL branches) | 32 / 113 non-macOS | 28.3% | — |
| **Fully hardened** (exec/debug disabled + both ASAR integrity fuses enabled) | **13 / 133** | **9.8%** | — |
| **Fully hardened + cookie encryption** | **9 / 133** | **6.8%** | — |

**Deterministic Fuse Grade distribution (macOS-only `CVE-2026-70597` cap):** `A+`: 9 · `A`: 4 · `B`: 6 · `C`: 8 · `D`: 6 · `F`: 100

### Cohort Sensitivity Check (Active / Patched Builds Only)

| Cohort | `n` | `RunAsNode` ON | `NODE_OPTIONS` ON | `--inspect` ON | `AsarIntegrity` ON | Fully Hardened |
|---|---:|---:|---:|---:|---:|---:|
| All audited releases | 133 | 102/133 (76.7%) | 97/128 (75.8%) | 97/128 (75.8%) | 17/128 (13.3%) | **13/133 (9.8%)** |
| 2026 releases only | 112 | 81/112 (72.3%) | 80/111 (72.1%) | 80/111 (72.1%) | 17/111 (15.3%) | **13/112 (11.6%)** |
| Patched Electron only (`>= 39.8.8 / 40.9.0 / 41.2.1`) | 91 | 62/91 (68.1%) | 63/91 (69.2%) | 62/91 (68.1%) | 16/91 (17.6%) | **12/91 (13.2%)** |

*(Older Electron 12–27 builds predate later Fuse v1 slots and therefore show `N/A`; percentages above divide strictly by apps exposing that slot. Platform note: archive discovery prefers Linux `.tar.gz`/`.deb`, so macOS/Windows builds are underrepresented, and Electron enforces `EnableEmbeddedAsarIntegrityValidation` primarily on macOS/Windows.)*

## Per-App Fuse Matrix

| Repository | Grade | Release | Platform | Electron | `RunAsNode` | `NODE_OPTIONS` | `--inspect` | `AsarIntegrity` | `OnlyLoadFromAsar` | `CookieEnc` |
|---|---|---|---|---|---|---|---|---|---|---|
| [`bitwarden/clients`](https://github.com/bitwarden/clients) | **`A+`** | `desktop-v2026.11.2` | macos | `45.4.1` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`Draculabo/AntigravityManager`](https://github.com/Draculabo/AntigravityManager) | **`A+`** | `v0.39.0` | linux | **`37.10.3`**\* | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`edrlab/thorium-reader`](https://github.com/edrlab/thorium-reader) | **`A+`** | `v3.5.1` | linux | `41.10.7` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`httptoolkit/httptoolkit-desktop`](https://github.com/httptoolkit/httptoolkit-desktop) | **`A+`** | `v1.28.0` | linux | `42.11.16` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`makecindy/cindy`](https://github.com/makecindy/cindy) | **`A+`** | `v0.1.204` | linux | `42.11.16` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`openbot-hub/openbot`](https://github.com/openbot-hub/openbot) | **`A+`** | `v0.96.2` | linux | `45.8.0` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | **`A+`** | `v0.27.4` | linux | `39.8.10` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`triliumnext/Trilium`](https://github.com/triliumnext/Trilium) | **`A+`** | `v0.108.1` | linux | `45.4.1` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`ytmdesktop/ytmdesktop`](https://github.com/ytmdesktop/ytmdesktop) | **`A+`** | `v2.1.0` | linux | `45.0.0` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`gitify-app/gitify`](https://github.com/gitify-app/gitify) | **`A`** | `v8.4.0` | linux | `45.8.1` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | DISABLED |
| [`mifi/lossless-cut`](https://github.com/mifi/lossless-cut) | **`A`** | `v3.70.2` | linux | `42.11.15` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | DISABLED |
| [`mrgodhani/raven-reader`](https://github.com/mrgodhani/raven-reader) | **`A`** | `v2.4.3` | linux | `44.11.6` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | DISABLED |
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
| [`itchio/itch`](https://github.com/itchio/itch) | **`C`** | `v26.22.0` | linux | `44.5.1` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`maotoumao/MusicFreeDesktop`](https://github.com/maotoumao/MusicFreeDesktop) | **`C`** | `v1.0.2` | linux | `45.5.0` | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED | ENABLED |
| [`obsidianmd/obsidian-releases`](https://github.com/obsidianmd/obsidian-releases) | **`C`** | `v1.16.2` | linux | `45.3.4` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED |
| [`szTheory/exifcleaner`](https://github.com/szTheory/exifcleaner) | **`C`** | `v4.8.0` | linux | `44.9.3` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`Zettlr/Zettlr`](https://github.com/Zettlr/Zettlr) | **`C`** | `v4.11.1` | linux | `44.12.0` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED |
| [`marktext/marktext`](https://github.com/marktext/marktext) | **`D`** | `v0.24.0` | linux | `45.0.0` | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`n8n-io/nod`](https://github.com/n8n-io/nod) | **`D`** | `nod-v0.11.4` | linux | `45.5.0` | ENABLED | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED |
| [`redis/RedisInsight`](https://github.com/redis/RedisInsight) | **`D`** | `3.12.0` | linux | `43.9.1` | DISABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`trezor/trezor-suite`](https://github.com/trezor/trezor-suite) | **`D`** | `v26.12.1` | macos | `44.11.2` | DISABLED | ENABLED | ENABLED | ENABLED | ENABLED | ENABLED |
| [`webadderallorg/Recordly`](https://github.com/webadderallorg/Recordly) | **`D`** | `v2.0.0` | linux | `43.8.13` | ENABLED | DISABLED | DISABLED | ENABLED | ENABLED | DISABLED |
| [`xushengfeng/eSearch`](https://github.com/xushengfeng/eSearch) | **`D`** | `15.8.0` | linux | `44.9.3` | DISABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`4gray/iptvnator`](https://github.com/4gray/iptvnator) | **`F`** | `v0.26.0` | linux | `43.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`aandrew-me/ytDownloader`](https://github.com/aandrew-me/ytDownloader) | **`F`** | `v4.3.0` | linux | `45.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`ai-shifu/ChatALL`](https://github.com/ai-shifu/ChatALL) | **`F`** | `v1.85.110` | linux | **`33.4.11`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`akosbalasko/yarle`](https://github.com/akosbalasko/yarle) | **`F`** | `v6.16.1` | linux | **`22.0.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`antares-sql/antares`](https://github.com/antares-sql/antares) | **`F`** | `v1.0.0` | linux | `45.3.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`anyproto/anytype-ts`](https://github.com/anyproto/anytype-ts) | **`F`** | `v0.58.0` | macos | `45.5.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`appium/appium-inspector`](https://github.com/appium/appium-inspector) | **`F`** | `v2026.12.1` | linux | `45.6.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`arduino/arduino-ide`](https://github.com/arduino/arduino-ide) | **`F`** | `2.3.11` | linux | **`30.1.2`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Automattic/simplenote-electron`](https://github.com/Automattic/simplenote-electron) | **`F`** | `v2.27.3` | linux | **`34.1.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`baiy/Ctool`](https://github.com/baiy/Ctool) | **`F`** | `v2.3.0` | linux | **`26.1.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | **`F`** | `v2.1.12` | linux | `44.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`beekeeper-studio/beekeeper-studio`](https://github.com/beekeeper-studio/beekeeper-studio) | **`F`** | `v6.3.6` | linux | `44.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`BilibiliVideoDownload/BilibiliVideoDownload`](https://github.com/BilibiliVideoDownload/BilibiliVideoDownload) | **`F`** | `v3.3.3` | linux | **`16.2.8`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`binaricat/Netcatty`](https://github.com/binaricat/Netcatty) | **`F`** | `v1.2.4` | linux | `45.5.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`BoostIO/BoostNote.next`](https://github.com/BoostIO/BoostNote.next) | **`F`** | `v0.23.1` | linux | **`12.2.3`**\* | ENABLED | N/A | N/A | N/A | N/A | N/A |
| [`cerebroapp/cerebro`](https://github.com/cerebroapp/cerebro) | **`F`** | `v0.11.0` | linux | **`20.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`chaiNNer-org/chaiNNer`](https://github.com/chaiNNer-org/chaiNNer) | **`F`** | `v0.26.1` | linux | `43.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`CherryHQ/cherry-studio`](https://github.com/CherryHQ/cherry-studio) | **`F`** | `v2.2.11` | linux | `45.8.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`DayuanJiang/next-ai-draw-io`](https://github.com/DayuanJiang/next-ai-draw-io) | **`F`** | `v0.5.2` | linux | `45.2.3` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`dbgate/dbgate`](https://github.com/dbgate/dbgate) | **`F`** | `v7.4.0` | linux | `44.7.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`dice2o/BingGPT`](https://github.com/dice2o/BingGPT) | **`F`** | `v0.3.7` | linux | **`24.4.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`docmirror/dev-sidecar`](https://github.com/docmirror/dev-sidecar) | **`F`** | `v2.3.5` | linux | `42.11.18` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`egoist/devdocs-desktop`](https://github.com/egoist/devdocs-desktop) | **`F`** | `v0.7.2` | linux | **`12.0.4`**\* | ENABLED | N/A | N/A | N/A | N/A | N/A |
| [`electerm/electerm`](https://github.com/electerm/electerm) | **`F`** | `v6.8.6` | linux | **`22.3.27`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`electron/fiddle`](https://github.com/electron/fiddle) | **`F`** | `v0.39.0` | macos | **`40.8.5`**\* | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`elie222/rakazo`](https://github.com/elie222/rakazo) | **`F`** | `v0.42.0` | macos | `45.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`emqx/MQTTX`](https://github.com/emqx/MQTTX) | **`F`** | `v1.14.1` | linux | **`39.2.7`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Fabio286/antares`](https://github.com/Fabio286/antares) | **`F`** | `v1.0.0` | macos | `45.3.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | **`F`** | `v7.2.3` | linux | `43.3.0` | ENABLED | ENABLED | ENABLED | ENABLED | ENABLED | DISABLED |
| [`Foundry376/Mailspring`](https://github.com/Foundry376/Mailspring) | **`F`** | `2.0.3` | linux | `45.6.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`FredrikNoren/ungit`](https://github.com/FredrikNoren/ungit) | **`F`** | `v1.5.30` | linux | **`40.6.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`freelensapp/freelens`](https://github.com/freelensapp/freelens) | **`F`** | `v2.2.0` | linux | `44.13.3` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`ganeshrvel/openmtp`](https://github.com/ganeshrvel/openmtp) | **`F`** | `v3.3.0` | macos | **`18.3.15`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`getopenscreen/openscreen`](https://github.com/getopenscreen/openscreen) | **`F`** | `v2.5.0` | linux | `41.2.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`gorilla-devs/GDLauncher`](https://github.com/gorilla-devs/GDLauncher) | **`F`** | `v1.1.30` | linux | **`19.1.9`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`hackjutsu/Lepton`](https://github.com/hackjutsu/Lepton) | **`F`** | `v2.0.0` | macos | `42.5.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Heroic-Games-Launcher/HeroicGamesLauncher`](https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher) | **`F`** | `v2.22.4` | macos | `43.1.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Hiram-Wong/zyfun`](https://github.com/Hiram-Wong/zyfun) | **`F`** | `v3.4.7` | linux | `41.4.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`httpie/desktop`](https://github.com/httpie/desktop) | **`F`** | `v2025.2.0` | macos | **`21.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`InukaAsith/TwinDesk`](https://github.com/InukaAsith/TwinDesk) | **`F`** | `v3.4.1` | windows | `44.10.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`jeffvli/feishin`](https://github.com/jeffvli/feishin) | **`F`** | `v1.17.0` | windows | `43.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`jitsi/jitsi-meet-electron`](https://github.com/jitsi/jitsi-meet-electron) | **`F`** | `v2026.12.1` | linux | `45.5.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`johannesjo/super-productivity`](https://github.com/johannesjo/super-productivity) | **`F`** | `v20.4.0` | linux | `44.10.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Kochava-Studios/witsy`](https://github.com/Kochava-Studios/witsy) | **`F`** | `v3.5.2` | macos | **`38.2.0`**\* | ENABLED | DISABLED | ENABLED | DISABLED | ENABLED | ENABLED |
| [`kubernetes-sigs/headlamp`](https://github.com/kubernetes-sigs/headlamp) | **`F`** | `v0.47.0` | linux | `43.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`KunAgent/Kun`](https://github.com/KunAgent/Kun) | **`F`** | `v0.4.11` | linux | `45.6.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`laurent22/joplin`](https://github.com/laurent22/joplin) | **`F`** | `v3.7.27` | macos | `42.11.18` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`lbryio/lbry-desktop`](https://github.com/lbryio/lbry-desktop) | **`F`** | `v0.53.9` | linux | **`17.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`liriliri/aya`](https://github.com/liriliri/aya) | **`F`** | `v1.14.2` | linux | **`30.5.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`logseq/logseq`](https://github.com/logseq/logseq) | **`F`** | `2.0.4` | linux | `42.11.16` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`lukehaas/RunJS`](https://github.com/lukehaas/RunJS) | **`F`** | `v4.1.0` | linux | `43.0.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`lutzroeder/netron`](https://github.com/lutzroeder/netron) | **`F`** | `v9.4.1` | macos | `45.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`lyswhut/lx-music-desktop`](https://github.com/lyswhut/lx-music-desktop) | **`F`** | `v2.12.7` | linux | `43.8.13` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`magiksoft/aider-desk`](https://github.com/magiksoft/aider-desk) | **`F`** | `v0.97.0` | macos | `45.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mdiri-ai/SoduWork`](https://github.com/mdiri-ai/SoduWork) | **`F`** | `v1.14.2` | linux | `44.9.3` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mediago-dev/mediago`](https://github.com/mediago-dev/mediago) | **`F`** | `v3.6.0` | linux | `43.8.3` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`microsoft/azuredatastudio`](https://github.com/microsoft/azuredatastudio) | **`F`** | `final` | linux | **`30.5.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mihomo-party-org/clash-party`](https://github.com/mihomo-party-org/clash-party) | **`F`** | `v2.0.6` | linux | `43.10.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`milind-soni/OpenMausBot`](https://github.com/milind-soni/OpenMausBot) | **`F`** | `v0.1.216` | linux | `43.8.13` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`minbrowser/min`](https://github.com/minbrowser/min) | **`F`** | `v1.35.8` | windows | `45.3.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mockoon/mockoon`](https://github.com/mockoon/mockoon) | **`F`** | `v9.12.0` | linux | `45.8.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Molunerfinn/PicGo`](https://github.com/Molunerfinn/PicGo) | **`F`** | `v3.1.0` | linux | **`38.7.2`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`mongodb-js/compass`](https://github.com/mongodb-js/compass) | **`F`** | `v1.55.0` | linux | `45.8.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`MuhammedKalkan/OpenLens`](https://github.com/MuhammedKalkan/OpenLens) | **`F`** | `v6.5.2-366` | linux | **`22.3.3`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`NanmiCoder/cc-haha`](https://github.com/NanmiCoder/cc-haha) | **`F`** | `v0.9.6` | linux | `42.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`nexmoe/VidBee`](https://github.com/nexmoe/VidBee) | **`F`** | `v2.6.1` | linux | `43.4.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`op7418/CodePilot`](https://github.com/op7418/CodePilot) | **`F`** | `v0.70.1` | linux | `45.3.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`OpenCoworkAI/open-codesign`](https://github.com/OpenCoworkAI/open-codesign) | **`F`** | `v0.5.1` | linux | `42.11.16` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`OutlineFoundation/outline-apps`](https://github.com/OutlineFoundation/outline-apps) | **`F`** | `v1.10.1` | linux | **`19.1.9`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`pavlobu/deskreen`](https://github.com/pavlobu/deskreen) | **`F`** | `v3.2.16` | linux | **`37.10.3`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`pear-devs/pear-desktop`](https://github.com/pear-devs/pear-desktop) | **`F`** | `v3.12.1` | linux | `45.3.2` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`poooi/poi`](https://github.com/poooi/poi) | **`F`** | `v12.0.1` | linux | `44.0.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`pulsar-edit/pulsar`](https://github.com/pulsar-edit/pulsar) | **`F`** | `v1.133.1` | linux | **`32.3.3`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`puneetsl/lotion`](https://github.com/puneetsl/lotion) | **`F`** | `v1.6.0` | linux | `41.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`qishibo/AnotherRedisDesktopManager`](https://github.com/qishibo/AnotherRedisDesktopManager) | **`F`** | `v1.7.6` | windows | **`12.2.3`**\* | ENABLED | N/A | N/A | N/A | N/A | N/A |
| [`ramboxapp/community-edition`](https://github.com/ramboxapp/community-edition) | **`F`** | `0.8.0` | linux | **`13.6.3`**\* | ENABLED | N/A | N/A | N/A | N/A | DISABLED |
| [`rullerzhou-afk/clawd-on-desk`](https://github.com/rullerzhou-afk/clawd-on-desk) | **`F`** | `v1.8.1` | linux | `41.10.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`saadkamal/opensky`](https://github.com/saadkamal/opensky) | **`F`** | `v0.9.14` | linux | `45.7.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`SchildiChat/schildichat-desktop`](https://github.com/SchildiChat/schildichat-desktop) | **`F`** | `v1.11.36-sc.3` | linux | **`25.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`session-foundation/session-desktop`](https://github.com/session-foundation/session-desktop) | **`F`** | `v1.19.2` | macos | **`40.0.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`shiftkey/desktop`](https://github.com/shiftkey/desktop) | **`F`** | `release-3.4.13-linux1` | linux | **`32.3.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`siddharthvaddem/openscreen`](https://github.com/siddharthvaddem/openscreen) | **`F`** | `v1.5.0` | linux | `41.2.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`sindresorhus/caprine`](https://github.com/sindresorhus/caprine) | **`F`** | `v2.61.0` | macos | **`29.0.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`siyuan-note/siyuan`](https://github.com/siyuan-note/siyuan) | **`F`** | `v3.9.0` | linux | `44.11.5` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`sqlectron/sqlectron-gui`](https://github.com/sqlectron/sqlectron-gui) | **`F`** | `v1.39.0` | linux | **`24.8.8`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`standardnotes/app`](https://github.com/standardnotes/app) | **`F`** | `@standardnotes/desktop@3.203.0` | macos | **`35.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`staniel359/muffon`](https://github.com/staniel359/muffon) | **`F`** | `v2.5.0` | linux | `44.4.5` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`streetwriters/notesnook`](https://github.com/streetwriters/notesnook) | **`F`** | `v3.4.15` | macos | **`37.10.3`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`superdb/zui`](https://github.com/superdb/zui) | **`F`** | `v1.18.0` | linux | **`30.0.5`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`tareqimbasher/NetPad`](https://github.com/tareqimbasher/NetPad) | **`F`** | `v0.12.0` | linux | **`36.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`truelockmc/streambert`](https://github.com/truelockmc/streambert) | **`F`** | `2.7.0` | linux | `45.2.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`upscayl/upscayl`](https://github.com/upscayl/upscayl) | **`F`** | `v2.15.0` | linux | **`27.3.10`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`usebruno/bruno`](https://github.com/usebruno/bruno) | **`F`** | `v4.4.0` | windows | `43.8.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`vercel/hyper`](https://github.com/vercel/hyper) | **`F`** | `v3.4.1` | macos | **`20.3.6`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`Voxelum/x-minecraft-launcher`](https://github.com/Voxelum/x-minecraft-launcher) | **`F`** | `v0.77.3` | linux | `43.8.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | **`F`** | `1.143.17232` | linux | `43.7.7` | ENABLED\*\* | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`wavetermdev/waveterm`](https://github.com/wavetermdev/waveterm) | **`F`** | `v0.14.5` | linux | **`41.1.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`wulkano/kap`](https://github.com/wulkano/kap) | **`F`** | `v3.6.0` | macos | **`13.6.9`**\* | ENABLED | N/A | N/A | N/A | N/A | DISABLED |
| [`yang991178/fluent-reader`](https://github.com/yang991178/fluent-reader) | **`F`** | `v1.3.2` | linux | `45.1.0` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`zulip/zulip-desktop`](https://github.com/zulip/zulip-desktop) | **`F`** | `v5.14.3` | linux | `45.4.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |

\* Electron version precedes `CVE-2026-70597` fixes (`39.8.8`, `40.9.0`, `41.2.1` — macOS TOCTOU race in parent signature verification for `ELECTRON_RUN_AS_NODE` / `NODE_OPTIONS` fuses). Non-macOS builds below `39.8.8` are flagged as EOL Electron branches, not for the macOS-specific advisory itself.  
\*\* `VSCodium` intentionally keeps `RunAsNode` enabled for its Node.js extension host architecture.

## Notable Highlights & Caveats

- **Only 13 of 133 apps (9.8%)** disabled all three Node execution/debug fuses *and* enabled both ASAR integrity fuses: `bitwarden/clients`, `Draculabo/AntigravityManager`, `edrlab/thorium-reader`, `gitify-app/gitify`, `httptoolkit/httptoolkit-desktop`, `makecindy/cindy`, `mifi/lossless-cut`, `mrgodhani/raven-reader`, `openbot-hub/openbot`, `RocketChat/Rocket.Chat.Electron`, `toeverything/AFFiNE`, `triliumnext/Trilium`, `ytmdesktop/ytmdesktop`.
- **Only 9 of 133 (6.8%)** also enabled `EnableCookieEncryption`: `bitwarden/clients`, `Draculabo/AntigravityManager`, `edrlab/thorium-reader`, `httptoolkit/httptoolkit-desktop`, `makecindy/cindy`, `openbot-hub/openbot`, `toeverything/AFFiNE`, `triliumnext/Trilium`, `ytmdesktop/ytmdesktop`.
- **10 macOS release builds** ship Electron versions prior to the `CVE-2026-70597` patches: `electron/fiddle` (`40.8.5`), `ganeshrvel/openmtp` (`18.3.15`), `httpie/desktop` (`21.2.0`), `Kochava-Studios/witsy` (`38.2.0`), `session-foundation/session-desktop` (`40.0.0`), `sindresorhus/caprine` (`29.0.1`), `standardnotes/app` (`35.2.0`), `streetwriters/notesnook` (`37.10.3`), `vercel/hyper` (`20.3.6`), `wulkano/kap` (`13.6.9`).
- **`ASAR-*` static regex counts stay in raw JSON only** (not ranked here) because minified bundles require manual review.
- **Canonical project note:** `Fabio286/antares` redirects to `antares-sql/antares` (`133` audited builds / `132` canonical projects); `siddharthvaddem/openscreen` is archived (`v1.5.0`) with active continuation at `getopenscreen/openscreen` (`v2.5.0`).
- **Build-time fuses are public release metadata**, not private exploits. No unsolicited public issues were auto-filed.
