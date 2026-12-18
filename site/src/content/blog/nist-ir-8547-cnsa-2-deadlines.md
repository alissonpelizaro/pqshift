---
title: "The dates are already written down: NIST IR 8547, CNSA 2.0 and what “deprecated” means"
description: "A practical reading of the post-quantum transition deadlines (2027, 2030, 2033 and 2035) and how to turn them into a plan that procurement, security and engineering can agree on."
date: 2026-12-17
order: 3
tags: ["Compliance", "NIST IR 8547", "CNSA 2.0", "Deadlines"]
image:
  src: /blog/nist-ir-8547-cnsa-2-deadlines.jpg
  alt: "Close-up of an hourglass, sand running through its narrow neck."
  credit: "John Morgan"
  license: "CC BY 2.0"
  licenseUrl: "https://creativecommons.org/licenses/by/2.0/"
  source: "https://commons.wikimedia.org/wiki/File:Hourglass_with_sand.jpg"
---

The most common objection to starting a post-quantum migration is uncertainty: nobody knows when a cryptographically relevant quantum computer will exist. That uncertainty is real, but it no longer decides the schedule. Governments have published dates, and those dates reach far beyond government systems through procurement, certification and customer requirements.

This note reads the two documents that matter most for engineering teams, NIST IR 8547 and the NSA's CNSA 2.0, and turns them into a working plan.

## NIST IR 8547: deprecated in 2030, disallowed in 2035

NIST Internal Report 8547, *Transition to Post-Quantum Cryptography Standards*, was published as a draft in November 2024. It describes how US federal systems should move from quantum-vulnerable public-key algorithms to the new standards. Because the federal government buys so much software and because FIPS 140 validation follows NIST's algorithm policy, its dates become the industry's dates.

The core of the document is one table:

| Algorithms | After 2030 | After 2035 |
|---|---|---|
| Quantum-vulnerable at 112-bit security (RSA-2048, DH-2048, and similar) | **Deprecated** | **Disallowed** |
| Quantum-vulnerable at 128-bit security or more (P-256, P-384, RSA-3072 and above, X25519, Ed25519) | Allowed | **Disallowed** |
| Below 112-bit security (RSA-1024, for example) | Already disallowed | |

It applies to digital signatures (RSA, ECDSA, EdDSA) and to key establishment (Diffie-Hellman, ECDH, RSA key transport).

The two words in the table have precise meanings, inherited from NIST SP 800-131A:

- **Deprecated** means you may still use the algorithm, but you accept a security risk by doing so. In practice it means "only with a documented exception, and with a plan to stop".
- **Disallowed** means the algorithm may not be used for that purpose at all.

Two consequences follow. First, 2030 is not the date by which RSA-2048 must disappear. It is the date after which it needs a justification. Second, 2035 is the end for *all* quantum-vulnerable public-key cryptography, including the strongest elliptic curves. There is no key size that buys an exemption.

## CNSA 2.0: stricter algorithms, earlier dates

The NSA's Commercial National Security Algorithm Suite 2.0, announced in September 2022, governs US National Security Systems. It goes further than NIST in two ways.

**It allows only the strongest parameter sets:** ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, LMS or XMSS for software and firmware signing, AES-256 and SHA-384 or SHA-512. A system that uses ML-KEM-768 is post-quantum, but it is not CNSA 2.0 compliant.

**It sets earlier milestones for some system types:**

| System type | Support and prefer CNSA 2.0 by | Use CNSA 2.0 exclusively by |
|---|---|---|
| Software and firmware signing | 2025 | 2030 |
| Web browsers, servers and cloud services | 2025 | 2033 |
| Traditional networking equipment (VPNs, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| Niche equipment | 2030 | 2033 |
| Custom and legacy applications | Update or replace by 2033 | |

From **1 January 2027**, new acquisitions for National Security Systems are expected to be CNSA 2.0 compliant. All National Security Systems are expected to be quantum-resistant by 2035, the goal set by National Security Memorandum 10 in 2022.

If you sell software, hardware or cloud services that end up in those systems, 2027 is your deadline. It is not 2035.

## The rest of the world is converging

The United States is not alone, and the dates line up:

- The **UK NCSC** asks organizations to complete discovery and planning by 2028, migrate their highest-priority systems by 2031 and finish by 2035.
- The **EU's coordinated roadmap** asks member states to start the transition by the end of 2026, protect high-risk use cases by 2030 and complete as much as feasible by 2035.
- US federal agencies already have to report an annual inventory of quantum-vulnerable systems under OMB memorandum M-23-02, and the Quantum Computing Cybersecurity Preparedness Act made the migration a legal obligation for them.

The common pattern is clear: **inventory now, high-risk systems by about 2030, everything by 2035.**

## Why these dates bind you even if you are not a government

**Procurement.** Requirements written into contracts arrive before the deadlines themselves. Buyers who must be compliant by 2030 start asking vendors for roadmaps, inventories and cryptographic bills of materials years earlier.

**Certification.** FIPS 140 validated modules follow NIST's algorithm transitions. When an algorithm becomes disallowed, products that depend on it lose a property their customers require.

**Product lifetimes.** A device shipped in 2027 with a ten-year support commitment will still be in the field in 2037. A certificate authority root created today may be trusted until 2045. The relevant date is not when you ship. It is when the last unit, key or signature you are responsible for stops being used.

**Long-lived data.** If the data you protect must stay confidential past the 2030s, the [harvest-now, decrypt-later](/shorbreak/blog/harvest-now-decrypt-later/) argument already puts you behind, whatever the regulation says.

## Turning dates into a plan

Work backwards from the deadlines, and give each phase an owner:

1. **Now: inventory.** You cannot schedule what you have not found. Build a cryptographic inventory that covers code, dependencies, certificates, configuration and live endpoints, and keep it current in CI rather than as a one-off spreadsheet.
2. **Now to 2027: key exchange on exposed systems.** Hybrid key exchange (X25519MLKEM768 in TLS, mlkem768x25519-sha256 in SSH) is often a version upgrade or a configuration change. Start where data is long-lived and endpoints face the internet.
3. **2027: procurement language.** Require post-quantum support, or a dated roadmap to it, in new purchases. If you sell into National Security Systems, ship CNSA 2.0 parameter sets.
4. **Before 2030: signatures and PKI.** Certificate hierarchies, code signing and firmware verification take the longest because they involve partners, hardware and clients you do not control. See [Trust now, forge later](/shorbreak/blog/certificates-and-signatures-trust-now-forge-later/).
5. **By 2035: nothing quantum-vulnerable left.** What remains in 2035 is a finding with no exception available.

## How Shorbreak encodes the dates

Shorbreak turns both documents into **profiles**, which decide each finding's severity and the deadline it prints:

```bash
# NIST IR 8547, the default
shorbreak scan .

# CNSA 2.0: stricter parameters, earlier dates
shorbreak scan . --profile cnsa-2.0
```

Every finding carries its deadline, for example `Disallowed after 2035 (NIST IR 8547)`, in the terminal, the HTML report, the JSON output and the CBOM. Under the `cnsa-2.0` profile, post-quantum algorithms below CNSA strength, such as ML-KEM-768 or ML-DSA-65, are reported as `PQS011 Below CNSA 2.0 parameters`, so a team selling into national security systems sees the gap before its customers do.

The profiles are plain YAML in the repository, in `internal/kb/data`, so you can review every date the tool uses and propose a change with a link to its source.

## The short version

The deadlines are no longer speculative: 2027 for new national security acquisitions, 2030 for deprecation of 112-bit algorithms and for the first CNSA "exclusive" milestones, 2033 for most remaining CNSA categories, and 2035 for the end of quantum-vulnerable public-key cryptography across the board. Uncertainty about quantum hardware is a reason to keep checking the forecasts. It is no longer a reason to wait.

*Further reading in the manual: [Regulatory timelines](/shorbreak/docs/concepts/timelines/), [shorbreak.yaml reference](/shorbreak/docs/reference/configuration/).*
