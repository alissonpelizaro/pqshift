---
title: "Shor, Grover and what a quantum computer actually breaks"
description: "A plain-language account of the two quantum algorithms behind the migration: why Shor's algorithm ends RSA and elliptic curves, why Grover's barely dents AES, how many qubits it would take, and the myths worth retiring."
date: 2026-12-17
order: 8
tags: ["Quantum threat", "Shor's algorithm", "Grover's algorithm", "Symmetric cryptography"]
image:
  src: /blog/shor-grover-symmetric-cryptography.jpg
  alt: "The gold-coloured dilution refrigerator of an IBM Q quantum computer on display at Fraunhofer."
  credit: "IBM Research"
  license: "CC BY 2.0"
  licenseUrl: "https://creativecommons.org/licenses/by/2.0/"
  source: "https://commons.wikimedia.org/wiki/File:IBM_Q_system_(Fraunhofer_2).jpg"
---

"Quantum computers will break encryption" is true in the way that "water damages buildings" is true. It tells you something is wrong, but not what to fix. Two algorithms explain almost all of the cryptographic impact of quantum computing, and they have very different consequences. Knowing which is which lets you spend migration effort where it matters.

## Shor's algorithm: the end of public-key cryptography as we know it

In 1994, Peter Shor showed that a quantum computer could factor integers and compute discrete logarithms in **polynomial time**. Almost all public-key cryptography in use today relies on one of these two problems being hard:

- **RSA** relies on factoring.
- **Diffie–Hellman** and **DSA** rely on discrete logarithms in finite fields.
- **Elliptic-curve cryptography** (ECDH, ECDSA, X25519, Ed25519) relies on discrete logarithms on elliptic curves.

The key word is *polynomial*. Classical attacks on RSA get exponentially harder as keys get longer, which is why we can stay ahead by increasing the size. Against Shor's algorithm, longer keys only add a modest, polynomial amount of work. RSA-4096 is not meaningfully safer than RSA-2048 against a quantum attacker. This is why NIST's transition plan disallows quantum-vulnerable public-key algorithms after 2035 *whatever their size*, and why "use bigger keys" is not a migration strategy.

Elliptic curves are, if anything, the easier target. Their keys are much smaller than RSA keys of the same classical strength, and published resource estimates put a 256-bit elliptic-curve key within reach of fewer logical qubits than RSA-2048. X25519 and ECDSA are not a safer stop on the way to post-quantum; they fall in the same group as RSA.

## How big a quantum computer?

Resource estimates for Shor's algorithm have dropped sharply as researchers improve the circuits:

- In 2019, Craig Gidney and Martin Ekerå estimated that factoring RSA-2048 would take about **20 million** noisy physical qubits running for about **8 hours**.
- In 2025, Gidney published a revised estimate of **fewer than one million** noisy qubits, running for **less than a week**.

The distinction between **physical** and **logical** qubits matters here. Physical qubits are noisy. Error correction combines many of them, often hundreds to a thousand, into one reliable logical qubit. Today's largest machines have hundreds to a few thousand physical qubits, not millions.

What has changed recently is error correction itself. In late 2024, Google reported that its 105-qubit Willow chip had crossed an important threshold: making the error-correcting code bigger made logical errors *less* frequent, not more. That does not mean a cryptographically relevant machine is close, but it removes one of the fundamental doubts about whether one can be built.

Nobody can give a reliable date. Planning does not need one. The [harvest-now-decrypt-later](/shorbreak/blog/harvest-now-decrypt-later/) argument depends only on whether your data must stay confidential longer than the time remaining, plus the time your migration takes.

## Grover's algorithm: a dent, not a break

In 1996, Lov Grover found a quantum algorithm for unstructured search. Applied to cryptography, it searches for a symmetric key or a hash preimage with about the square root of the classical number of attempts. On paper, that halves the security level: a 128-bit key would offer 64 bits of security.

In practice, the threat is much smaller than the paper version suggests:

- **Grover's algorithm is sequential.** Its iterations must run one after another on a coherent quantum state. Splitting the search across many machines helps only with the square root of the number of machines. Running 2⁶⁴ sequential quantum operations, each slowed down by error correction, is far beyond any plausible machine.
- **The overhead is enormous.** Each iteration evaluates the full cipher as a reversible quantum circuit on logical qubits.

That is why **NIST keeps AES-128 approved** in its post-quantum transition plan and treats it as the reference point for its lowest post-quantum security category. AES-192 and AES-256 provide even more margin. For hash functions, the quantum collision algorithm (Brassard–Høyer–Tapp) needs so much quantum memory that it is not better than the best classical approaches once costs are counted. SHA-256 is fine.

There is one important difference in national guidance. **CNSA 2.0**, the NSA's suite for U.S. National Security Systems, requires **AES-256** and **SHA-384 or SHA-512**. It does this out of caution for the most sensitive systems, not because AES-128 is expected to fall. If you sell to that market, use the larger parameters. Otherwise there is no quantum reason to rush a symmetric migration.

## Putting it together

| Primitive | Examples | Quantum attack | What to do |
|---|---|---|---|
| Key exchange | RSA key transport, DH, ECDH, X25519 | Shor: broken | Hybrid now (X25519MLKEM768), ML-KEM long term |
| Signatures | RSA, DSA, ECDSA, Ed25519 | Shor: broken | ML-DSA, SLH-DSA, LMS/XMSS; plan long-lived keys first |
| Symmetric encryption | AES-128, AES-256, ChaCha20 | Grover: weakened | Keep; AES-256 where CNSA 2.0 applies |
| Hashes and MACs | SHA-256, SHA-3, HMAC | Grover/BHT: weakened | Keep; SHA-384/512 where CNSA 2.0 applies |
| Already broken | MD5, SHA-1, DES, RC4 | Classical attacks today | Replace now, quantum or not |

The last row is a useful reminder. A cryptographic inventory done for post-quantum reasons always turns up algorithms that are broken by classical computers today. They should be first in the queue.

## Myths worth retiring

**"Quantum computers will break all encryption."** They threaten public-key cryptography. Symmetric encryption and hashes survive with today's sizes or a modest increase. That is what makes migration possible at all: the bulk encryption of data does not change, only how keys are agreed and how identities are proven.

**"We will switch when quantum computers are announced."** Data recorded today can be decrypted later, and large migrations take years. By the time an announcement comes, the window for protecting today's data has closed.

**"Post-quantum cryptography needs quantum hardware."** It does not. ML-KEM and ML-DSA are ordinary algorithms that run on ordinary CPUs, often faster than the algorithms they replace. A recent browser very likely negotiates ML-KEM with many of the sites you visit every day.

**"Quantum key distribution is the real answer."** QKD uses physics to distribute keys over dedicated optical links. It needs special hardware, has distance limits, and still depends on classical authentication. The NSA does not support QKD for National Security Systems, and the UK NCSC and France's ANSSI have published similar cautions. For almost everyone, post-quantum cryptography is the practical path.

**"The new algorithms are experimental."** ML-KEM, ML-DSA and SLH-DSA were standardized as FIPS 203, 204 and 205 in August 2024, after an eight-year public process. Hybrid key exchange built on ML-KEM is already deployed by default in major browsers, OpenSSL, Go and OpenSSH.

## How Shorbreak uses this

Shorbreak's categories follow the same split:

- Shor-vulnerable key establishment, signatures, certificates and key material are reported as `PQS001` to `PQS004`, with deadlines from the selected profile.
- Algorithms broken classically today, such as MD5, SHA-1, DES and RC4, are `PQS005 Classically broken algorithm`, whatever the quantum timeline.
- Under the `cnsa-2.0` profile, algorithms that are quantum-safe but below CNSA's parameter sets, such as AES-128, SHA-256, ML-KEM-768 and ML-DSA-65, are reported as `PQS011 Below CNSA 2.0 parameters` at low severity.

```bash
shorbreak scan .                      # NIST IR 8547 profile
shorbreak scan . --profile cnsa-2.0   # stricter parameters for National Security Systems
shorbreak kb algorithms               # the algorithm catalog with quantum status
```

*Further reading in the manual: [The quantum threat to cryptography](/shorbreak/docs/concepts/quantum-threat/), [The post-quantum standards](/shorbreak/docs/concepts/standards/), [Finding categories](/shorbreak/docs/reference/categories/).*
