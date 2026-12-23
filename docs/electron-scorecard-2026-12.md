# 2026 Open-Source Electron Fuse & ASAR Hardening Scorecard (20 Apps)

Reproducible offline audit of official public GitHub Release archives (`.tar.gz` / `.zip`) for 20 widely used open-source Electron desktop apps, collected on **`2026-12-23`** with `asar-census` (`CGO_ENABLED=0`, zero network during scanning, **zero downloaded binaries executed**). Each archive's full SHA-256 digest is recorded in [`electron_scorecard_2026-12-23.json`](electron_scorecard_2026-12-23.json) before extraction, and temporary files are deleted immediately after scanning.

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/run_scorecard.py \
  --bin /tmp/asar-census \
  --max-apps 30 \
  --out docs/electron_scorecard_2026-12-23.json
```

## Aggregate Findings (`19 / 20` Fuse Wires Decoded)

| Fuse / Check | Count | Share |
|---|---:|---:|
| `RunAsNode` **ENABLED** | 12 / 19 | 63.2% |
| `EnableNodeOptionsEnvironmentVariable` **ENABLED** | 12 / 19 | 63.2% |
| `EnableNodeCliInspectArguments` **ENABLED** | 11 / 19 | 57.9% |
| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | 3 / 19 | 15.8% |
| `OnlyLoadAppFromAsar` **ENABLED** | 7 / 19 | 36.8% |
| `EnableCookieEncryption` **ENABLED** | 4 / 19 | 21.1% |
| `GrantFileProtocolExtraPrivileges` **ENABLED** | 16 / 19 | 84.2% |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (all platforms) | 5 / 19 | 26.3% |
| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**macOS builds** — `CVE-2026-70597`) | 4 / 19 | 21.1% |
| **Fully hardened** (exec/debug disabled + both ASAR integrity fuses enabled) | **2 / 19** | **10.5%** |

*(Note: `vercel/hyper v3.4.1` ships Electron `20.3.6`, which predates the `GrantFileProtocolExtraPrivileges` fuse slot.)*

## Per-App Fuse Matrix

| Repository | Release | Platform | Electron | `RunAsNode` | `NODE_OPTIONS` | `--inspect` | `AsarIntegrity` | `OnlyLoadFromAsar` | `CookieEnc` |
|---|---|---|---|---|---|---|---|---|---|
| [`bitwarden/clients`](https://github.com/bitwarden/clients) | `desktop-v2026.11.2` | macos | `45.4.1` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | `v0.27.4` | linux | `39.8.10` | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED | ENABLED |
| [`agalwood/Motrix`](https://github.com/agalwood/Motrix) | `v2.7.2` | windows | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`electron/fiddle`](https://github.com/electron/fiddle) | `v0.39.0` | macos | **`40.8.5`**\* | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | DISABLED |
| [`Eugeny/tabby`](https://github.com/Eugeny/tabby) | `v1.0.238` | linux | `43.7.0` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`jgraph/drawio-desktop`](https://github.com/jgraph/drawio-desktop) | `v33.0.6` | windows | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED |
| [`mattermost/desktop`](https://github.com/mattermost/desktop) | `v6.4.3` | linux | `45.2.1` | DISABLED | DISABLED | DISABLED | DISABLED | ENABLED | ENABLED |
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | `v2.1.12` | linux | `44.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | `v7.2.3` | linux | `43.3.0` | ENABLED | ENABLED | ENABLED | ENABLED | ENABLED | DISABLED |
| [`Heroic-Games-Launcher/HeroicGamesLauncher`](https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher) | `v2.22.4` | macos | `43.1.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`laurent22/joplin`](https://github.com/laurent22/joplin) | `v3.7.27` | macos | `42.11.18` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`logseq/logseq`](https://github.com/logseq/logseq) | `2.0.4` | linux | `42.11.16` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`marktext/marktext`](https://github.com/marktext/marktext) | `v0.24.0` | linux | `45.0.0` | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`usebruno/bruno`](https://github.com/usebruno/bruno) | `v4.4.0` | windows | `43.8.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | `1.143.17232` | linux | `43.7.7` | ENABLED\*\* | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`sindresorhus/caprine`](https://github.com/sindresorhus/caprine) | `v2.61.0` | macos | **`29.0.1`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`standardnotes/app`](https://github.com/standardnotes/app) | `@standardnotes/desktop@3.203.0` | macos | **`35.2.0`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`upscayl/upscayl`](https://github.com/upscayl/upscayl) | `v2.15.0` | linux | **`27.3.10`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`vercel/hyper`](https://github.com/vercel/hyper) | `v3.4.1` | macos | **`20.3.6`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`RocketChat/Rocket.Chat.Electron`](https://github.com/RocketChat/Rocket.Chat.Electron) | `4.20.0` | linux | n/a | (no wire found) | — | — | — | — | — |

\* Electron version precedes `CVE-2026-70597` fixes (`39.8.8`, `40.9.0`, `41.2.1` — macOS TOCTOU race in parent signature verification for `ELECTRON_RUN_AS_NODE` / `NODE_OPTIONS` fuses). Linux builds below `39.8.8` (`upscayl 27.3.10`) are flagged for running an EOL Electron branch, not for the macOS-specific advisory itself.  
\*\* `VSCodium` intentionally keeps `RunAsNode` enabled for its Node.js extension host architecture.

## Key Takeaways & Honest Caveats

- **Only 2 of 19 decoded apps (toeverything/AFFiNE, bitwarden/clients)** disabled all three Node execution/debug fuses (`RunAsNode`, `NODE_OPTIONS`, `--inspect`) *and* enabled both ASAR integrity fuses (`EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar`).
- **4 macOS release builds** ship Electron versions prior to the `CVE-2026-70597` patches: `electron/fiddle v0.39.0` (`40.8.5`), `vercel/hyper v3.4.1` (`20.3.6`), `standardnotes/app @standardnotes/desktop@3.203.0` (`35.2.0`), `sindresorhus/caprine v2.61.0` (`29.0.1`).
- **Build-time fuses are public release metadata**, not private exploits. Most apps inherit Electron defaults unless explicitly flipped with `@electron/fuses`.
- **`ASAR-*` static regex counts are kept only in the raw JSON** (not ranked here) because minified bundles require manual review to filter comments, docs, and public client keys.
- **Real-world testing fixed two bugs in `asar-census`:** (1) `zip` extraction stripping `+x` on Linux and macOS fuse wires residing in `Contents/Frameworks/Electron Framework` (`v0.2.2`), and (2) reverse-DNS Linux binary names like `com.Mattermost.Desktop` where `filepath.Ext()` returned `.Desktop` (`v0.2.3`). Detection improved from **`5/12` → `19/20`**.
- AppImages skipped by `unsquashfs` (offset heuristic matched an earlier `hsqs` sequence inside the ELF runtime) and `janhq/jan` (non-ASAR Tauri/custom macOS bundle) are recorded transparently under `skipped` in the JSON. `RocketChat/Rocket.Chat.Electron 4.20.0` is kept in the matrix as `no wire found`.
