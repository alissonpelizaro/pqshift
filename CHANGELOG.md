# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-18

### Changed

- **The project is now called Shorbreak.** It was released as PQShift in 0.1.0; other projects already used that name. There are no compatibility aliases. When you upgrade, rename:
  - the binary and Go module: `go install github.com/alissonpelizaro/shorbreak/cmd/shorbreak`;
  - the GitHub Action: `alissonpelizaro/shorbreak`;
  - `pqshift.yaml` to `shorbreak.yaml`, and `.pqshift/` to `.shorbreak/`;
  - inline `pqshift:ignore` comments to `shorbreak:ignore`;
  - the `pqshift:` property prefix in CBOMs, the report file names and the `PQSHIFT_*` GitLab variables. `diff` does not read the readiness or status properties of CBOMs written by 0.1.0.

## [0.1.0] - 2026-12-17

First public release.

### Added

- `scan` with five engines:
  - **Source code**: 78 rules for Python, Java, Kotlin, JavaScript, TypeScript, C, C++ and C#, plus a syntax-tree engine for Go.
  - **Dependencies**: Go, PyPI, npm, Maven, Gradle, Cargo, Conan and vcpkg, checked against a catalog of 49 libraries.
  - **Certificates and keys**: PEM (including indented or escaped inside YAML and JSON), DER, OpenSSH, PKCS#12 and JKS; ML-DSA certificates.
  - **Configuration**: nginx, Apache, HAProxy, OpenSSH, OpenVPN, strongSwan, WireGuard, Terraform and cert-manager.
  - **Live endpoints**: `probe tls` and `probe ssh` record the groups an endpoint accepts, its certificate chain, host keys and key exchange.
- Policy profiles `nist-ir-8547` (default) and `cnsa-2.0`. Under CNSA 2.0, parameters below its requirements (AES-128, SHA-256, ML-KEM-768) are flagged.
- Mosca-based risk priority (P1–P4) from asset retention, exposure and data labels declared in `pqshift.yaml`.
- Outputs: table, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown and a self-contained HTML report. CBOM and SARIF are validated against the official schemas in tests.
- `fix` puts hybrid key exchange first in nginx, Apache, HAProxy and OpenSSH configuration, Go `CurvePreferences` and `go.mod` `godebug`. It shows a dry-run diff with preconditions by default.
- `baseline`, inline `pqshift:ignore` suppressions with justification, and `diff` to compare CBOMs over time.
- `init`, `rules`, `categories` and `kb` (algorithms, libraries, profiles) commands, each with `--json`.
- Composite GitHub Action with SARIF upload, CBOM artifact and job summary; GitLab CI template.
- Public benchmark corpus with precision and recall gates in CI.
- Website and manual with full-text search, published to GitHub Pages.

[Unreleased]: https://github.com/alissonpelizaro/shorbreak/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/alissonpelizaro/shorbreak/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/alissonpelizaro/shorbreak/releases/tag/v0.1.0
