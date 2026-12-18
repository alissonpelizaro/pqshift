<p align="center">
  <img src="site/public/og.png" alt="Shorbreak: find the cryptography a quantum computer will break, before someone records it" width="820">
</p>

<p align="center">
  <a href="https://github.com/alissonpelizaro/shorbreak/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/alissonpelizaro/shorbreak/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/alissonpelizaro/shorbreak/releases"><img alt="Release" src="https://img.shields.io/github/v/release/alissonpelizaro/shorbreak?sort=semver&color=e5462c"></a>
  <a href="https://pkg.go.dev/github.com/alissonpelizaro/shorbreak"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/alissonpelizaro/shorbreak.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/alissonpelizaro/shorbreak"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/alissonpelizaro/shorbreak/badge"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-16150f"></a>
</p>

<p align="center">
  <b><a href="https://alissonpelizaro.github.io/shorbreak/">Website</a></b> ·
  <b><a href="https://alissonpelizaro.github.io/shorbreak/docs/quickstart/">Quickstart</a></b> ·
  <b><a href="https://alissonpelizaro.github.io/shorbreak/docs/">Manual</a></b> ·
  <b><a href="https://alissonpelizaro.github.io/shorbreak/docs/project/benchmark/">Benchmark</a></b>
</p>

# Shorbreak

**Shorbreak is an open-source scanner for post-quantum migration.** It inventories RSA, Diffie-Hellman and elliptic-curve cryptography across source code, dependencies, certificates, configuration and live TLS/SSH endpoints. It ranks every finding by the data that cryptography protects, maps it to the NIST and NSA deadlines, and proposes the fix. The inventory is exported as a CycloneDX 1.6 **CBOM** and as **SARIF** for code scanning.

It is a single static binary. It runs offline, needs no account, and collects no telemetry.

```bash
go install github.com/alissonpelizaro/shorbreak/cmd/shorbreak@latest
shorbreak scan .
```

![shorbreak scan output: severity, Mosca-based priority, category and the replacement for every finding](site/public/shots/scan.png)

## Why now

A cryptographically relevant quantum computer will break RSA, Diffie-Hellman and elliptic-curve cryptography with Shor's algorithm. The migration deadline does not start when that computer exists, for two reasons:

- **Harvest now, decrypt later.** Traffic protected by classical key exchange today can be recorded and decrypted later. If your data must stay secret for 30 years, it is already exposed.
- **Trust now, forge later.** A root certificate or firmware-signing key valid until 2040 must resist forgery until 2040.

The dates are already set:

| When | What | Source |
|---|---|---|
| Aug 2024 | ML-KEM, ML-DSA and SLH-DSA standardized (FIPS 203, 204, 205) | NIST |
| 1 Jan 2027 | New National Security System acquisitions must be CNSA 2.0 compliant | NSA |
| 2030 | 112-bit RSA and Diffie-Hellman deprecated | NIST IR 8547 |
| 2035 | All quantum-vulnerable public-key algorithms disallowed | NIST IR 8547, NSM-10 |

Organizations cannot migrate what they have not found. Cryptography is rarely where a grep would find it. It can be pinned in a lockfile, implied by a toolchain version, embedded as PEM inside a Helm values file, or negotiated by a load balancer nobody has looked at in years. Shorbreak builds that inventory and keeps it current on every pull request.

## What it finds

| Engine | Looks at |
|---|---|
| **Source code** | Go (full syntax tree), Python, Java, Kotlin, JavaScript, TypeScript, C, C++, C#: 78 rules, import-gated, comment-aware |
| **Dependencies** | `go.mod`, requirements, pyproject, Poetry and uv locks, `package.json`, `pom.xml`, Gradle, Cargo, Conan, vcpkg, checked against a catalog of 49 libraries and the version that adds post-quantum support |
| **Certificates & keys** | PEM anywhere (even indented in YAML or escaped in JSON), DER, OpenSSH, PKCS#12, JKS; key types, sizes, curves, validity; ML-DSA certificates recognized |
| **Configuration** | nginx, Apache, HAProxy, OpenSSH, OpenVPN, strongSwan, WireGuard, Terraform, cert-manager |
| **Live endpoints** | `shorbreak probe tls` and `shorbreak probe ssh`: which groups a server actually accepts, one by one; certificate chains; SSH host keys and key exchange |

Every finding carries a category (`PQS001`–`PQS011`), a severity under the selected profile, a **Mosca-based priority** (P1–P4) computed from the retention and exposure you declare, the deadline that applies, and the replacement: ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS or a hybrid such as `X25519MLKEM768`.

## Fix, prove and gate

```bash
shorbreak init                                    # describe assets, retention and exposure
shorbreak scan . -v                               # P1 = harvestable today
shorbreak fix .                                   # hybrid key exchange for TLS/SSH config, as a diff
shorbreak scan . --format cyclonedx -o app.cdx.json
shorbreak diff q3.cdx.json q4.cdx.json            # migration progress, release over release
shorbreak baseline . -o .shorbreak/baseline.json     # accept today's debt; CI fails only on new risk
```

`fix` changes configuration only (nginx, Apache, HAProxy, OpenSSH, Go `CurvePreferences`, `go.mod` `godebug`). It puts the hybrid group first, keeps the classical groups as a fallback, and prints the version each change requires before anything is written.

![shorbreak fix: the hybrid group first, classical as fallback, preconditions stated](site/public/shots/fix.png)

## In CI

The repository is a GitHub Action. Findings appear in code scanning, the CBOM is kept as an artifact, and the job summary shows the readiness score.

```yaml
# .github/workflows/shorbreak.yml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: alissonpelizaro/shorbreak@v0
        with:
          fail-on: high
          baseline: .shorbreak/baseline.json
```

A GitLab CI template lives in [`ci/gitlab/`](ci/gitlab/shorbreak.gitlab-ci.yml). For Jenkins, Azure Pipelines and others, see the [CI guide](https://alissonpelizaro.github.io/shorbreak/docs/guides/other-ci/).

## Outputs

| Format | Use |
|---|---|
| `table` | Terminal, the default |
| `cyclonedx` | CycloneDX 1.6 CBOM, validated against the official schema in CI |
| `sarif` | SARIF 2.1.0 for GitHub code scanning and IDEs, validated against the official schema |
| `json` | Full result for scripts |
| `markdown` | Pull request comments and job summaries |
| `html` | A self-contained report you can attach to a ticket; works offline |

Exit codes: `0` success, `1` policy failure (`--fail-on`), `2` error.

## Benchmark

Detection quality is measured on a public labelled corpus in [`bench/`](bench/), and CI fails if precision drops below 0.95 or recall below 0.90.

| Labels | True positives | False positives | False negatives | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 107 | 105 | 0 | 2 | 1.000 | 0.981 |

The two known misses are documented on the [benchmark page](https://alissonpelizaro.github.io/shorbreak/docs/project/benchmark/): an algorithm name held in a Java variable and an aliased PyCryptodome import. The corpus is still small. The most useful contribution is a real-world snippet that Shorbreak gets wrong.

## Documentation

The [manual](https://alissonpelizaro.github.io/shorbreak/docs/) covers installation, every guide (scanning, probing, CI, baselines, risk context, fixing, CBOM), the concepts behind the scoring, and generated reference pages for the CLI, configuration, categories, rules, algorithms and libraries. It has full-text search: press <kbd>/</kbd> anywhere on the site.

## Scope

Shorbreak recommends; it does not implement cryptography. Probes perform handshakes only, against endpoints you own or are authorized to test. See the [roadmap](https://alissonpelizaro.github.io/shorbreak/docs/project/roadmap/) for what is next: Rust and Swift rules, container images and binaries, service meshes, cloud inventories.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Everyone taking part in this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[Apache License 2.0](LICENSE). Shorbreak is not affiliated with NIST or NSA; standards are cited, not endorsed.
