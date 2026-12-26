# asar-census

[![CI](https://github.com/h4-labs/asar-census/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/asar-census/actions/workflows/ci.yml)

Checks packaged Electron binaries (PE, ELF, Mach-O, AppImage) and `resources/app.asar` archives offline — without launching Electron, extracting files to disk, or installing Node.js.

> **Unified 2-layer scanning:** Need Layer-1 Electron binary fuse/signing checks combined with Layer-2 `app.asar`/JS AST analysis, SBOMs (CycloneDX 1.7 / SPDX 2.3), SARIF 2.1.0, `--baseline` CI gating, and `.bundletrace.yaml` policy controls in one Rust binary? See [`h4-labs/bundletrace`](https://github.com/h4-labs/bundletrace).

![asar-census demo terminal output](docs/demo-cli.svg)

## What It Checks

- **Streaming Electron Fuse Wire Decoder (`internal/fuses`):**
  Scans arbitrarily large binaries in overlapping 4 MiB chunks for the official sentinel (`dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`) and decodes Fuse v1 bits:
  - `FUSE-001` (`HIGH`): `RunAsNode` enabled (`ELECTRON_RUN_AS_NODE=1`, CVE-2025-55002 class)
  - `FUSE-002` (`HIGH`): `EnableNodeOptionsEnvironmentVariable` enabled (`NODE_OPTIONS` injection)
  - `FUSE-003` (`HIGH`): `EnableNodeCliInspectArguments` enabled (`--inspect`)
  - `FUSE-004` (`CRITICAL`): `EnableEmbeddedAsarIntegrityValidation` enabled **without** `OnlyLoadAppFromAsar` (unpacked `app/` integrity bypass)
  - `FUSE-005` (`MEDIUM`): `EnableCookieEncryption` disabled
  - `FUSE-006` (`MEDIUM`): `GrantFileProtocolExtraPrivileges` enabled
  - `FUSE-007` (`LOW`): `EnableEmbeddedAsarIntegrityValidation` disabled
  - `FUSE-CVE-2026-70597` (`HIGH`): embedded Electron version prior to `39.8.8`, `40.9.0`, or `41.2.1`
- **Zero-Extraction Chromium Pickle / ASAR Reader (`internal/asar`):**
  Reads `app.asar` headers directly with strict bounds (`64 MiB` header cap, `2 MiB` per scanned JS/TS/JSON file) and skips `node_modules/`.
- **First-Party Electron Static Checks (`internal/audit`):**
  - `ASAR-001` (`CRITICAL`): `nodeIntegration: true` / `nodeIntegrationInWorker: true`
  - `ASAR-002` (`CRITICAL`): `contextIsolation: false`
  - `ASAR-003` (`HIGH`): `sandbox: false`
  - `ASAR-004` (`HIGH`): `webSecurity: false` / `allowRunningInsecureContent: true`
  - `ASAR-005` (`HIGH`): `shell.openExternal()` without an apparent `https:`/protocol/`new URL(` guard within ±240 bytes of the call site
  - `ASAR-006` (`MEDIUM`): overbroad `contextBridge.exposeInMainWorld` (`ipcRenderer`/`require`/`child_process`)
  - `ASAR-007` (`HIGH`): hardcoded credential patterns (deterministically redacted — never prints raw values)
  - `ASAR-008` (`MEDIUM`): stray unpacked `app/` directory alongside `app.asar`
  - `ASAR-009` (`HIGH`/`CRITICAL`): macOS `Contents/Info.plist` missing `ElectronAsarIntegrity` (`HIGH`), malformed block (`HIGH`), or SHA-256 mismatch against the packaged `app.asar` JSON header (`CRITICAL`) when `EnableEmbeddedAsarIntegrityValidation` is enabled
  - `ASAR-010` (`HIGH`): `package.json` `main` entrypoint containing parent-directory traversal (`..`)
  - `ASAR-WARN-001` (`LOW`): oversized file inside `app.asar` skipped above the 2 MiB per-file scan cap
- **Offline Executable Code-Signing & Entitlements (`internal/signing`):**
  - `SIGN-MAC-001` (`HIGH`): top-level macOS Mach-O executable is unsigned or ad-hoc signed (`CS_ADHOC`)
  - `SIGN-MAC-002` (`HIGH`): macOS Mach-O executable omits Hardened Runtime (`CS_RUNTIME = 0x10000`)
  - `SIGN-MAC-003` (`HIGH`/`CRITICAL`): macOS Mach-O executable enables `get-task-allow` / `cs.debugger` (`CRITICAL`), `disable-library-validation`, `allow-dyld-environment-variables`, or `disable-executable-page-protection` (`HIGH`)
  - `SIGN-MAC-004` (`HIGH`/`CRITICAL`): nested macOS `Contents/Frameworks/*.app/Contents/MacOS/*` helper executable is weaker than the main binary (unsigned/ad-hoc, omits `CS_RUNTIME`, or adds an injection entitlement absent from the main executable, e.g., `Helper (Plugin).app` `disable-library-validation`)
  - `SIGN-WIN-001` (`HIGH`): Windows PE executable lacks an embedded Authenticode `WIN_CERT_TYPE_PKCS_SIGNED_DATA` signature (`IMAGE_DIRECTORY_ENTRY_SECURITY`)

## Install

```bash
# Homebrew (macOS / Linux)
brew tap h4-labs/tap
brew install asar-census

# Scoop (Windows)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/asar-census

# Go
go install github.com/h4-labs/asar-census/cmd/asar-census@latest
```

Prebuilt `darwin/linux/windows` static binaries with `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/h4-labs/asar-census/releases).

## Quick Start

```bash
# Offline synthetic demo (zero network)
asar-census demo

# Audit one Electron binary, app.asar, or install directory
asar-census scan --format markdown /path/to/App
asar-census scan --format sarif --out electron.sarif /path/to/App

# Emit a self-contained SVG hardening grade shield (A+ to F)
asar-census badge --label "electron fuses" --out fuses.svg /path/to/App

# Emit a copy-paste @electron/fuses remediation snippet (optionally keeping intentional fuses)
asar-census scan --format fix --allow-fuse RunAsNode /path/to/App

# Fleet census across a directory of Electron apps
asar-census census /path/to/Applications
```

## GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: h4-labs/asar-census@v0.3.0
  with:
    path: "./dist/MyApp"
    format: sarif
    output: asar-census.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: asar-census.sarif
```

## Real-World Research

- [Interactive Electron Fuse Scorecard Explorer](https://h4-labs.github.io/asar-census/) · [Markdown Report (**133 Release Builds / 132 Canonical Projects**)](docs/electron-scorecard-2026-12.md) · [CSV](docs/electron_scorecard_2026-12-23.csv) · [Raw JSON (SHA-256)](docs/electron_scorecard_2026-12-23.json) — reproducible offline audit (`scripts/run_scorecard.py` supporting `.tar.gz`/`.zip`/`.deb`/Type-2 `.AppImage`, SHA-256 deduplicated, zero downloaded binaries executed; `105` Linux, `20` macOS, `8` Windows; note `Fabio286/antares` redirects to `antares-sql/antares` — both `v1.0.0`, macOS vs Linux — and archived `siddharthvaddem/openscreen v1.5.0` precedes active `getopenscreen/openscreen v2.5.0`). Cross-checked **`9/9`** Fuse v1 slots against official `@electron/fuses` (`0` diffs on Linux ELF `Trilium` and Windows PE `WebCord`). Across **133/133** decoded builds (denominators reflect apps exposing each slot; older Electron 12–27 builds mark newer slots `N/A`): **`102/133` (`76.7%`) keep `RunAsNode` enabled**, **`97/128` (`75.8%`) keep `NODE_OPTIONS` enabled**, **`97/128` (`75.8%`) keep `--inspect` enabled**, **`17/128` (`13.3%`) enable `EnableEmbeddedAsarIntegrityValidation`**, **`24/128` (`18.8%`) enable `OnlyLoadAppFromAsar`**, **`102/112` (`91.1%`) keep `GrantFileProtocolExtraPrivileges` enabled**, **`13/133` (`9.8%`)** are fully hardened (**`9/133`, `6.8%`** with cookie encryption too), and **`10/20` (`50.0%`) macOS builds** precede `CVE-2026-70597` fixes. Even restricted to **patched Electron only (`>= 39.8.8 / 40.9.0 / 41.2.1`, `n=91`)**, `62/91` (`68.1%`) keep `RunAsNode` on and only `12/91` (`13.2%`) are hardened. Grade distribution (macOS-only `CVE-2026-70597` cap): `A+`: 9 · `A`: 4 · `B`: 6 · `C`: 8 · `D`: 6 · `F`: 100.
- [macOS Mach-O Fuse, `CVE-2026-70597` & `Info.plist` Integrity Audit (**46 Apps**)](docs/macos-integrity-2026-12.md) · [Raw JSON (SHA-256)](docs/macos_integrity_2026-12.json) — dedicated offline macOS `.zip` pass (`scripts/audit_macos_integrity.py`) independently validating `Contents/Info.plist` `ElectronAsarIntegrity` via stdlib `plistlib`: **`32/46` (`69.6%`)** keep `RunAsNode` on, **`10/44` (`22.7%`)** enable `EnableEmbeddedAsarIntegrityValidation` (**`10/10`** match `app.asar` header SHA-256), **`14/44` (`31.8%`)** enable `OnlyLoadAppFromAsar`, **`19/46` (`41.3%`)** precede `CVE-2026-70597` fixes (including `wavetermdev/waveterm v0.14.5` on `41.1.0`), **`6/46` (`13.0%`)** earn grade `A+`, `mattermost/desktop v6.4.3` enables ASAR integrity on macOS (`A+`) despite disabling it on Linux, and `mongodb-js/compass v1.55.0` and `arduino/arduino-ide 2.3.11` retain only Electron's stock `Resources/default_app.asar` entry (`AsarInt=DISABLED`).
- [3-OS Electron Fuse v1 Parity Audit (Linux × macOS × Windows, **44 Apps**)](docs/parity-3os-2026-12.md) · [Raw JSON (SHA-256)](docs/parity_3os_2026-12.json) — offline intersection across official Linux archives (`.tar.gz`/`.deb`/`.AppImage`), macOS `.zip` bundles, and Windows `.zip`/NSIS `.exe`/`.nsis.7z` installers unpacked via `7z` (`scripts/audit_3os_parity.py`, zero execution): **`41/44` (`93.2%`)** match across all 6 core Fuse v1 slots, while **`3/44` (`6.8%`)** diverge (`bitwarden/clients desktop-v2026.11.2`: `AsarInt` `OFF / ON / ON` with `OnlyAsar` `ON` on all 3 OSes; `trezor/trezor-suite v26.12.1`: `AsarInt` and `OnlyAsar` `OFF / ON / ON`, raw Linux ELF bytes `b'011100011'`; `mattermost/desktop v6.4.3`: `AsarInt` `OFF / ON / OFF`, raw Windows PE bytes `b'010001001'`). Note that Electron enforces `EnableEmbeddedAsarIntegrityValidation` on macOS and Windows only.
- [macOS Code-Signature, Hardened Runtime & Entitlements Audit (**46 Apps**)](docs/macos-codesign-2026-12.md) · [Raw JSON (SHA-256)](docs/macos_codesign_2026-12.json) — pure-Python stdlib Mach-O `LC_CODE_SIGNATURE` (`CS_SuperBlob` / `CS_CodeDirectory` / `CSSLOT_ENTITLEMENTS`) audit across all 46 official macOS `.zip` bundles from the Integrity Audit (`scripts/audit_macos_codesign.py`, zero macOS required, zero execution, `46/46` SHA-256 matched, `0` entitlement parse errors): **`42/46` (`91.3%`)** enable Hardened Runtime (`CS_RUNTIME`), **`2/46`** are ad-hoc signed (`marktext v0.24.0`, `antares v1.0.0`), **`2/46`** are unsigned (`ytmdesktop v2.1.0` — despite grade `A+` on Fuses — and `escrcpy v3.3.1`), **`23/46` (`50.0%`)** set `disable-library-validation`, **`13/46` (`28.3%`)** set `allow-dyld-environment-variables`, **`2/46`** ship `cs.debugger` (`logseq 2.0.4`, `upscayl v2.15.0`), **`19/46` (`41.3%`)** declare TCC privacy entitlements, **`5/46`** have weaker Helper `.app` entitlements than their main binary (signed apps where main enforces `CS_RUNTIME`), and **`29/46` (`63.0%`)** carry at least one main injection entitlement (**`27/46`, `58.7%`** compound exposure when excluding grade-`A` `RocketChat/Rocket.Chat.Electron 4.20.0` and `gitify-app/gitify v8.4.0`, which disable `RunAsNode`/`NODE_OPTIONS` and enable `AsarInt`).
- [Windows PE Authenticode & Cross-OS Code-Signing Parity Audit (**44 Apps**)](docs/win-authenticode-2026-12.md) · [Raw JSON (SHA-256)](docs/win_authenticode_2026-12.json) — offline PE `IMAGE_DIRECTORY_ENTRY_SECURITY` + `openssl pkcs7` audit matching `docs/parity_3os_2026-12.json` (`scripts/audit_win_authenticode.py`, zero execution, `44/44` SHA-256 matched): **`24/44` (`54.5%`)** sign the installed main Windows `.exe` (`23/24` timestamped; `0/44` self-signed; `0/44` SHA-1-only; `vercel/hyper v3.4.1` is legacy dual-signed SHA-1 + nested SHA-256), **`16/25`** `.exe` installers are signed with **`1/25` installer-only gap** (`RSSNext/Folo desktop/v1.19.0`: signed `SignPath Foundation` installer, unsigned `Folo.exe` inside), **`16/44` (`36.4%`)** are signed on macOS only (unsigned on Windows), and **`4/44` (`9.1%`)** are unsigned or ad-hoc on both OSes.
- **Combined 3-OS Pass Rate (`n=44`):** Requiring `A+`/`A` Fuse v1 grades on macOS and Windows (plus `RunAsNode=OFF` and `OnlyLoadAppFromAsar=ON` on Linux), patched Electron (`>= 39.8.8 / 40.9.0 / 41.2.1`), matching macOS `Info.plist` `ElectronAsarIntegrity`, macOS Developer ID + Hardened Runtime with zero main or helper injection entitlements, and a timestamped non-SHA-1-only Windows Authenticode signature on the installed main `.exe`, **`1/44` (`2.3%`)** pass every check (`bitwarden/clients desktop-v2026.11.2`). Five additional apps miss on a single gap: `mattermost/desktop v6.4.3` (Windows `AsarInt=OFF`, grade `B`), `RocketChat/Rocket.Chat.Electron 4.20.0` (main `disable-library-validation`), `toeverything/AFFiNE v0.27.4` (`Helper (Plugin).app` `disable-library-validation`), `triliumnext/Trilium v0.108.1` (`Helper (Plugin).app` `disable-library-validation`), and `RSSNext/Folo desktop/v1.19.0` (unsigned `Folo.exe` inside its signed installer).

## Limitations

- Static heuristic checks (`ASAR-005`, `ASAR-006`, `ASAR-007`) cannot replace dynamic IPC testing or manual review of heavily obfuscated bundles.
- Electron version detection looks for embedded `Electron/<x.y.z>` strings; stripped or repackaged binaries without that string skip the version check.
- `asar-census` does not extract or execute code from analyzed applications.

## License

MIT — see [LICENSE](LICENSE).
