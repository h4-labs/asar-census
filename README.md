# asar-census

[![CI](https://github.com/h4-labs/asar-census/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/asar-census/actions/workflows/ci.yml)

Checks packaged Electron binaries (PE, ELF, Mach-O, AppImage) and `resources/app.asar` archives offline — without launching Electron, extracting files to disk, or installing Node.js.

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
  - `ASAR-009` (`HIGH`): macOS `Contents/Info.plist` missing `ElectronAsarIntegrity` when `EnableEmbeddedAsarIntegrityValidation` is enabled
  - `ASAR-010` (`HIGH`): `package.json` `main` entrypoint containing parent-directory traversal (`..`)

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

# Fleet census across a directory of Electron apps
asar-census census /path/to/Applications
```

## GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: h4-labs/asar-census@v0.2.4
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

- [Interactive Electron Fuse Scorecard Explorer](https://h4-labs.github.io/asar-census/) · [Markdown Report (**52 Apps**)](docs/electron-scorecard-2026-12.md) · [CSV](docs/electron_scorecard_2026-12-23.csv) · [Raw JSON (SHA-256)](docs/electron_scorecard_2026-12-23.json) — reproducible offline audit (`scripts/run_scorecard.py` + `scripts/expand_scorecard.py` + `scripts/build_scorecard_site.py`, SHA-256 deduplicated). Cross-checked **`9/9`** Fuse v1 slots against official `@electron/fuses` (`0` diffs on Linux ELF `Trilium` and Windows PE `WebCord`). Across **52/52 (100%)** decoded apps: **`34/52` (`65.4%`) keep `RunAsNode` enabled**, **`35/52` (`67.3%`) keep `NODE_OPTIONS` enabled**, **`34/52` (`65.4%`) keep `--inspect` enabled**, only **`8/52` (`15.4%`) enable `EnableEmbeddedAsarIntegrityValidation`**, only **`6/52` (`11.5%`)** are fully hardened (**`4/52`, `7.7%`** with cookie encryption too), and **`7/52` macOS builds** precede `CVE-2026-70597` fixes. Grade distribution: `A+`: 4 · `A`: 2 · `B`: 5 · `C`: 4 · `D`: 3 · `F`: 34.

## Limitations

- Static heuristic checks (`ASAR-005`, `ASAR-006`, `ASAR-007`) cannot replace dynamic IPC testing or manual review of heavily obfuscated bundles.
- Electron version detection looks for embedded `Electron/<x.y.z>` strings; stripped or repackaged binaries without that string skip the version check.
- `asar-census` does not extract or execute code from analyzed applications.

## License

MIT — see [LICENSE](LICENSE).
