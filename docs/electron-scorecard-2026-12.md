# 2026 Open-Source Electron Fuse & ASAR Hardening Scorecard (15 Apps)

Reproducible offline audit of official public GitHub Release archives (`.tar.gz` / `.zip`) for 15 widely used open-source Electron desktop apps, collected on **`2026-12-23`** using `asar-census` (`CGO_ENABLED=0`, zero network during scanning, **zero downloaded binaries executed**). Each archive's SHA-256 was recorded before extraction and temporary files were deleted immediately after scanning.

## Reproduce

```bash
go build -o /tmp/asar-census ./cmd/asar-census
python3 scripts/run_scorecard.py \
  --bin /tmp/asar-census \
  --max-apps 15 \
  --out docs/electron_scorecard_2026-12-23.json
```

Raw machine-readable data (including full release asset SHA-256 digests): [`electron_scorecard_2026-12-23.json`](electron_scorecard_2026-12-23.json).

## Aggregate Findings (`13 / 15` Fuse Wires Decoded)

| Fuse / Check | Count | Share |
|---|---:|---:|
| `RunAsNode` **ENABLED** | 8 / 13 | 61.5% |
| `EnableNodeOptionsEnvironmentVariable` **ENABLED** | 8 / 13 | 61.5% |
| `EnableNodeCliInspectArguments` **ENABLED** | 7 / 13 | 53.8% |
| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | 2 / 13 | 15.4% |
| `OnlyLoadAppFromAsar` **ENABLED** | 5 / 13 | 38.5% |
| `EnableCookieEncryption` **ENABLED** | 2 / 13 | 15.4% |
| `GrantFileProtocolExtraPrivileges` **ENABLED** | 12 / 13 | 92.3% |
| Electron version `< 39.8.8 / 40.9.0 / 41.2.1` (`CVE-2026-70597`) | 2 / 13 | 15.4% |

*(Note: `vercel/hyper v3.4.1` ships Electron `20.3.6`, which predates the `GrantFileProtocolExtraPrivileges` fuse slot; hence 12 enabled, 0 disabled, 1 absent.)*

## Per-App Fuse Matrix

| Repository | Release | Asset | Electron | `RunAsNode` | `NODE_OPTIONS` | `--inspect` | `AsarIntegrity` | `OnlyLoadFromAsar` | `CookieEnc` |
|---|---|---|---|---|---|---|---|---|---|
| [`toeverything/AFFiNE`](https://github.com/toeverything/AFFiNE) | `v0.27.4` | `linux-x64.zip` | `39.8.10` | DISABLED | DISABLED | DISABLED | **ENABLED** | **ENABLED** | ENABLED |
| [`jgraph/drawio-desktop`](https://github.com/jgraph/drawio-desktop) | `v33.0.6` | `windows.zip` | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | **ENABLED** | ENABLED |
| [`agalwood/Motrix`](https://github.com/agalwood/Motrix) | `v2.7.2` | `win.zip` | `45.8.2` | DISABLED | DISABLED | DISABLED | DISABLED | **ENABLED** | DISABLED |
| [`Eugeny/tabby`](https://github.com/Eugeny/tabby) | `v1.0.238` | `linux-x64.tar.gz` | `43.7.0` | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`electron/fiddle`](https://github.com/electron/fiddle) | `v0.39.0` | `darwin-x64.zip` | **`40.8.5`**\* | DISABLED | DISABLED | DISABLED | DISABLED | **ENABLED** | DISABLED |
| [`ferdium/ferdium-app`](https://github.com/ferdium/ferdium-app) | `v7.2.3` | `linux.tar.gz` | `43.3.0` | ENABLED | ENABLED | ENABLED | **ENABLED** | **ENABLED** | DISABLED |
| [`marktext/marktext`](https://github.com/marktext/marktext) | `v0.24.0` | `linux.tar.gz` | `45.0.0` | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED | DISABLED |
| [`balena-io/etcher`](https://github.com/balena-io/etcher) | `v2.1.12` | `linux-x64.zip` | `44.9.1` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`logseq/logseq`](https://github.com/logseq/logseq) | `2.0.4` | `linux-x86_64.zip` | `42.11.16` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`VSCodium/vscodium`](https://github.com/VSCodium/vscodium) | `1.143.17232` | `linux-x64.tar.gz` | `43.7.7` | ENABLED\*\* | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`usebruno/bruno`](https://github.com/usebruno/bruno) | `v4.4.0` | `x64_win.zip` | `43.8.4` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`laurent22/joplin`](https://github.com/laurent22/joplin) | `v3.7.27` | `mac.zip` | `42.11.18` | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| [`vercel/hyper`](https://github.com/vercel/hyper) | `v3.4.1` | `mac-x64.zip` | **`20.3.6`**\* | ENABLED | ENABLED | ENABLED | DISABLED | DISABLED | DISABLED |
| `mattermost/desktop` | `v6.4.3` | `linux-x64.tar.gz` | n/a | (no wire found) | — | — | — | — | — |
| `RocketChat/Rocket.Chat.Electron` | `4.20.0` | `linux-x64.tar.gz` | n/a | (no wire found) | — | — | — | — | — |

\* `electron/fiddle v0.39.0` (`40.8.5 < 40.9.0`) and `vercel/hyper v3.4.1` (`20.3.6 < 39.8.8`, EOL) precede the `CVE-2026-70597` patched releases.  
\*\* `VSCodium` intentionally keeps `RunAsNode` enabled for its Node.js extension host model.

## Key Takeaways & Honest Caveats

- **Only 1 of 13 decoded apps (`toeverything/AFFiNE`)** disabled all three Node execution/debug fuses (`RunAsNode`, `NODE_OPTIONS`, `--inspect`) *and* enabled both ASAR integrity fuses (`EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar`).
- **Build-time fuses are public release metadata**, not private exploits. Many Electron apps inherit upstream defaults unless explicitly hardened with `@electron/fuses`.
- **`ASAR-*` static source counts are omitted from the headline ranking above** (available as raw counts in the JSON) because regex checks inside large minified bundles require manual review to rule out non-security matches, comments, or public client keys.
- **Why running on real releases mattered:** Testing against these 15 real archives caught a real `asar-census` binary-discovery bug (`zip` extraction stripping `+x` on Linux, and macOS fuse wires living inside `Contents/Frameworks/Electron Framework`). Fixed in `v0.2.2`, raising fuse-wire detection from `5/12` to `13/15`.
- `mattermost/desktop` and `RocketChat/Rocket.Chat.Electron` Linux `.tar.gz` archives did not yield a fuse sentinel in this pass and are kept explicitly in the table rather than silently dropped.
