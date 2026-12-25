# Security Policy

## Reporting a Vulnerability

To report a security issue in `asar-census`, use GitHub Private Vulnerability Reporting on `h4-labs/asar-census`. Please do not open public issues with exploit details or real credentials.

## Supported Versions

Security fixes target the latest minor release and `main`.

## Design Boundaries

- `asar-census` inspects binaries and `app.asar` archives strictly offline without executing analyzed code or extracting archives to disk.
- ASAR header reads are capped at `64 MiB` and per-entry text scans at `2 MiB`.
- Secret matches (`ASAR-007`) emit masked prefixes and 12-hex SHA-256 fingerprints only — never raw credentials.
