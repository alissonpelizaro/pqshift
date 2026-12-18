# Security policy

## Supported versions

Shorbreak is pre-1.0. Security fixes are released for the latest minor version only.

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting**: open the repository's **Security** tab, then **Report a vulnerability**. Do not open a public issue, discussion or pull request.

Please include:

- the Shorbreak version (`shorbreak version`) and platform;
- what an attacker can do, and the input needed (a file, a repository layout, a server response);
- a minimal reproduction, if you can share one.

You can expect an acknowledgement within **three working days**. For confirmed issues, you can expect a fix or a mitigation plan within **thirty days**. You will be credited in the advisory unless you prefer otherwise.

## In scope

- Code execution, path traversal or file writes outside what was requested, triggered by scanned content.
- Key material or secrets written to reports, logs or terminal output beyond the single source line documented below.
- `shorbreak fix --write` changing anything other than the files listed in the diff it printed.
- Probes sending anything other than standard TLS and SSH handshake messages.
- Weaknesses in the release pipeline: checksums, provenance attestations, the GitHub Action.

## Not vulnerabilities

- **Detection misses and false alarms** are bugs. Please open a normal issue, ideally with a labelled snippet for the benchmark corpus.
- Findings in the deliberately vulnerable examples under `examples/` and `bench/testdata/`.

## What Shorbreak does with your code

- It **reads** files under the path you give it. Private keys are parsed only to learn their type and size. Key material is never printed, logged or written to any report.
- It **writes** only the reports and baseline you request. With `fix --write`, it also writes the configuration files listed in the diff.
- It **connects** to nothing, except the endpoints you pass to `shorbreak probe`.
- It collects **no telemetry** and checks for no updates.

Reports include the single source line of each finding. If your code keeps secrets on the same line as a cryptographic call, review reports before sharing them outside your organization.

## Verifying a release

Every archive is listed in `checksums.txt` and has a build provenance attestation:

```bash
sha256sum --check --ignore-missing checksums.txt
gh attestation verify shorbreak_<version>_<os>_<arch>.tar.gz --repo alissonpelizaro/shorbreak
```
