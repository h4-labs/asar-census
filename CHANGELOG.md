# Changelog

All notable changes to `asar-census` are documented here.

## [0.4.0] - 2026-12-27

### Added
- Offline macOS Mach-O `LC_CODE_SIGNATURE`, Hardened Runtime, entitlements, and nested Helper `.app` signature checks (`SIGN-MAC-004`) plus Windows PE Authenticode verification (`internal/signing`).
- 44-app 3-OS (Linux/macOS/Windows) Electron Fuse parity audit, 46-app macOS `Info.plist` & codesign audit, 44-app Windows PE Authenticode audit, and 133-build scorecard summary banner on the static explorer.
- Cross-dataset SHA-256 overlap verification and `3-OS` pass-rate checks in CI.
- `action-gh-release` pin upgraded to `v3.1.0` and GitHub Actions dependencies updated.

### Fixed
- Prevented `uint64` slice wraparound in fat64/Mach-O/PE bounds checks and bounded fat Mach-O signature slices.
- Preserved `N/A` fuse slots in site/docs/action reporting, verified PE certificate directories, enforced strict XML plist parsing, and fixed Vesktop/Heroic entitlement reporting.

## [0.3.0] - 2026-12-25

### Added
- Deterministic Fuse v1 grade engine (`A+`..`F`) reusing `IsVulnerableToCVE202670597`, separating macOS `CVE-2026-70597` warnings from non-macOS EOL branches.
- `asar-census badge` subcommand and `scan --format badge` generating self-contained SVG grade shields.
- `scan --format fix` (with `--allow-fuse`) emitting copy-paste `@electron/fuses` remediation snippets and `app.asar` header SHA-256 notes.
- `fail-on` input on `action.yml` (both `scan` and `census` modes) plus `badge`/`fix` format support and Windows runner `.exe` handling.
- Real-world **133-build** (`132` canonical projects) SHA-256-deduplicated OSS Electron Fuse Scorecard, 46-app macOS Integrity & Code-Signature audits, 44-app 3-OS Parity & Windows Authenticode audits, and interactive zero-CDN explorer.

### Fixed
- Upgraded `ASAR-009` to compute and verify the actual `app.asar` JSON header SHA-256 against macOS `Contents/Info.plist` `ElectronAsarIntegrity`.
- Added placeholder and Shannon-entropy filtering to `ASAR-007` secret regexes to cut false positives on bundled fixtures.
- Unified Electron CVE/EOL logic between `fuses.go` and `grade.go` and added `scripts/run_scorecard.py` ELF64 AppImage and `.deb` extraction.

## [0.2.4] - 2026-12-22
- Previous tagged release (initial 27-app scorecard baseline).
