---
title: "The cryptographic bill of materials, explained with a real CBOM"
description: "What a CBOM is, how CycloneDX 1.6 models algorithms, certificates and protocols, how to read one component field by field, and how to use two CBOMs to measure a migration instead of describing it."
date: 2026-12-17
order: 5
tags: ["CBOM", "CycloneDX", "Inventory", "Compliance"]
image:
  src: /blog/cbom-cyclonedx-cryptographic-inventory.jpg
  alt: "A wooden library card catalog with rows of small labelled drawers and brass handles."
  credit: "MarkBuckawicki"
  license: "CC0 1.0"
  licenseUrl: "https://creativecommons.org/publicdomain/zero/1.0/"
  source: "https://commons.wikimedia.org/wiki/File:Wooden_Card_Catalog_Furniture.jpg"
---

Every serious post-quantum guidance document starts with the same step: *build an inventory*. NIST's migration project, the NSA's CNSA 2.0 guidance, the UK NCSC's timeline and the U.S. federal memo OMB M-23-02 all ask organizations to know which cryptography they use and where before they change any of it.

A spreadsheet can hold an inventory. It cannot be diffed, validated, merged across teams or read by another tool. That is the gap the **cryptographic bill of materials** (CBOM) fills.

## From SBOM to CBOM

A software bill of materials lists the components a system is built from: packages, versions, licences, hashes. It answers "are we affected by this CVE?" in minutes instead of weeks.

A CBOM applies the same idea to cryptography. It lists cryptographic assets rather than packages:

- **algorithms**, with their primitive, parameters and security level;
- **certificates**, with subject, issuer and validity;
- **protocols**, such as TLS or SSH, with the versions and cipher suites in use;
- **related cryptographic material**: keys, secrets, tokens.

Each entry also records where it was found. The CBOM idea started as research work at IBM and became part of [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/), released by OWASP in April 2024. Ecma International standardized that version as ECMA-424 the same year. That matters in practice: a CBOM is not a vendor format, and tools that already read CycloneDX SBOMs can read it.

## Anatomy of a real component

Here is one component, unedited, from the CBOM Shorbreak writes for its example service. It describes an elliptic-curve Diffie–Hellman key agreement in a Python file:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/algorithm/ecdh-key-agree",
  "name": "ECDH",
  "description": "ECDH key agreement",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "key-agree",
      "executionEnvironment": "unknown",
      "implementationPlatform": "unknown",
      "cryptoFunctions": ["keyderive"],
      "nistQuantumSecurityLevel": 0
    },
    "oid": "1.3.132.1.12"
  },
  "evidence": {
    "occurrences": [{
      "location": "api/crypto.py",
      "line": 20,
      "additionalContext": "return private_key.exchange(ec.ECDH(), peer_public)"
    }]
  },
  "properties": [
    { "name": "shorbreak:quantumStatus", "value": "vulnerable" },
    { "name": "shorbreak:category",      "value": "PQS001" },
    { "name": "shorbreak:deadline",      "value": "Disallowed after 2035 (NIST IR 8547)" },
    { "name": "shorbreak:remediation",   "value": "Use a hybrid key exchange (X25519MLKEM768 or SecP256r1MLKEM768)." },
    { "name": "shorbreak:riskScore",     "value": "92" },
    { "name": "shorbreak:priority",      "value": "P1" }
  ]
}
```

Field by field:

- **`type: cryptographic-asset`** is the component type CycloneDX 1.6 added for CBOMs.
- **`assetType`** is one of `algorithm`, `certificate`, `protocol` or `related-crypto-material`. It decides which property block follows.
- **`primitive`** classifies what the algorithm does. The vocabulary includes `key-agree`, `kem`, `pke`, `signature`, `hash`, `ae` (authenticated encryption), `mac`, `kdf` and others. The primitive matters more than the name for the migration: key agreement is exposed to [harvest now, decrypt later](/shorbreak/blog/harvest-now-decrypt-later/), while signatures are exposed to forgery later.
- **`cryptoFunctions`** records how it is used here: `keygen`, `sign`, `verify`, `encapsulate`, `keyderive` and so on.
- **`nistQuantumSecurityLevel`** is the number a migration dashboard needs. `0` means the algorithm offers no security against a quantum attacker. ML-KEM-768 would be `3`, ML-KEM-1024 `5`.
- **`oid`** identifies the algorithm unambiguously, whatever the code called it.
- **`evidence.occurrences`** lists every place the asset appears. One component can have many occurrences, so the CBOM stays readable as the code base grows.
- **`properties`** carries what the standard has no field for. Shorbreak prefixes its own with `shorbreak:`: quantum status, finding category, the deadline under the selected profile, the recommended fix, and a contextual risk score with its priority.

## Certificates and libraries

A certificate becomes its own component with `certificateProperties`:

```json
"cryptoProperties": {
  "assetType": "certificate",
  "certificateProperties": {
    "subjectName": "CN=records.example.gov,O=Example Records Agency",
    "issuerName":  "CN=records.example.gov,O=Example Records Agency",
    "notValidBefore": "2026-03-01T00:00:00Z",
    "notValidAfter":  "2028-03-01T00:00:00Z",
    "certificateFormat": "X.509"
  }
}
```

The validity dates make a CBOM useful for planning, not just for listing. A certificate that expires in 2028 will be replaced in the normal course of operations. What matters is whether the replacement can be post-quantum by then.

Libraries appear as ordinary `library` components with a package URL, such as `pkg:pypi/cryptography@42.0.8`. They connect the CBOM to the SBOM world and to the fix: the upgrade that unlocks ML-KEM and ML-DSA.

## Producing one

```bash
shorbreak scan . --format cyclonedx -o app.cdx.json
shorbreak probe tls --targets-file endpoints.txt --format cyclonedx -o endpoints.cdx.json
```

For the example service, the scan reports 19 findings, and the CBOM groups them into 16 components: 11 algorithms, one certificate, one protocol and three libraries. The X25519 key agreement appears in three files but is one component with three occurrences. Shorbreak's test suite validates the output against the official CycloneDX 1.6 JSON schema on every commit.

## Measuring a migration with two CBOMs

The most useful property of a CBOM is that you can compare two of them. Take the example service, apply Shorbreak's configuration fixes (hybrid groups for nginx, sshd and the Go worker), scan again, and compare:

```bash
shorbreak diff before.cdx.json after.cdx.json
```

```text
Quantum readiness: 0% → 21%

Added (2)
  + X25519MLKEM768                     algorithm                hybrid         3 occurrence(s)
  + sntrup761x25519                    algorithm                hybrid         1 occurrence(s)

Removed (0)

Changed (0)
```

Two things are worth noticing. First, readiness moved for a measurable reason that anyone can audit. Second, nothing was removed: the classical groups stay as fallback for clients that do not speak the hybrid yet. That is the expected shape of a hybrid migration, and a CBOM diff shows it honestly, without suggesting the work is finished.

In a pull request, the same comparison becomes a gate:

```yaml
- run: shorbreak scan . --format cyclonedx -o pr.cdx.json --fail-on none
- run: shorbreak diff main.cdx.json pr.cdx.json --fail-on-new
```

With `--fail-on-new`, the job fails only when the change introduces new quantum-vulnerable or broken assets, or more occurrences of existing ones. `--json` gives the same result to dashboards. `diff` works on any CycloneDX file with cryptographic assets, not only those Shorbreak writes.

## Where CBOMs are going

- **Federal reporting.** OMB M-23-02 asks U.S. agencies for an annual inventory of quantum-vulnerable cryptographic systems. A machine-readable format makes that a by-product of the build rather than a yearly data call.
- **Procurement.** Buyers are starting to ask suppliers for a CBOM next to the SBOM, the same way SBOMs moved from good practice to contract requirement.
- **Continuous tracking.** One CBOM per release, stored next to the SBOM, gives the simplest honest migration metric there is: readiness over time.

## Limits to keep in mind

- **A CBOM records what was found, not what runs.** Static analysis can miss an algorithm chosen at runtime, and a library may negotiate something different in production. Pair repository scans with [endpoint probes](/shorbreak/docs/guides/probing/).
- **The standard does not define risk.** Quantum status, deadlines and priorities are vendor properties. Read them as one tool's assessment, not as part of the standard.
- **A CBOM is sensitive.** It is a precise map of your weakest cryptography. Store and share it like a penetration-test report, not like a public SBOM.

*Further reading in the manual: [CBOM and progress tracking](/shorbreak/docs/guides/cbom/), [Output formats](/shorbreak/docs/reference/output-formats/), [Baselines and suppressions](/shorbreak/docs/guides/baselines/).*
