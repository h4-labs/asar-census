# Changelog

All notable changes to `asar-census` are documented here.

## [Unreleased]

### Added
- Deterministic Fuse v1 grade engine (`A+`..`F`) reusing `IsVulnerableToCVE202670597`, separating macOS `CVE-2026-70597` warnings from non-macOS EOL branches.
- `asar-census badge` subcommand and `scan --format badge` generating self-contained SVG grade shields.
- `scan --format fix` (with `--allow-fuse`) emitting copy-paste `@electron/fuses` remediation snippets and `app.asar` header SHA-256 notes.
- `fail-on` input on `action.yml` plus `badge`/`fix` format support.
- Real-world **67-app** SHA-256-deduplicated OSS Electron Fuse Scorecard (`.tar.gz`, `.zip`, `.deb`, ELF64 `.AppImage`), cross-checked `9/9` against `@electron/fuses` on Linux ELF and Windows PE, with interactive zero-CDN cohort explorer (`All` / `2026` / `Patched Electron`).

### Fixed
- Upgraded `ASAR-009` to compute and verify the actual `app.asar` JSON header SHA-256 against macOS `Contents/Info.plist` `ElectronAsarIntegrity`.
- Added placeholder and Shannon-entropy filtering to `ASAR-007` secret regexes to cut false positives on bundled fixtures.
- Unified Electron CVE/EOL logic between `fuses.go` and `grade.go` and added `scripts/run_scorecard.py` ELF64 AppImage and `.deb` extraction.

## [0.2.4] - 2026-12-22
- Previous tagged release (initial 27-app scorecard baseline).
