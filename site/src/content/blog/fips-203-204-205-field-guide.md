---
title: "ML-KEM, ML-DSA and SLH-DSA: a field guide to FIPS 203, 204 and 205"
description: "What each of NIST's first post-quantum standards does, which parameter set to choose, how large keys and signatures get, and what replaces RSA and elliptic curves where."
date: 2026-12-17
order: 2
tags: ["Standards", "ML-KEM", "ML-DSA", "SLH-DSA", "NIST"]
image:
  src: /blog/fips-203-204-205-field-guide.jpg
  alt: "The entrance sign at Gate A of the NIST campus in Gaithersburg, Maryland."
  credit: "G. Edward Johnson"
  license: "CC BY 4.0"
  licenseUrl: "https://creativecommons.org/licenses/by/4.0/"
  source: "https://commons.wikimedia.org/wiki/File:NIST_sign_Gaithersburg_MD_2026-10-21_10-03-45.jpg"
---

On 13 August 2024, NIST published the first three Federal Information Processing Standards for post-quantum cryptography: FIPS 203, FIPS 204 and FIPS 205. They are the result of a public competition that started in 2016, went through several rounds of cryptanalysis by the global research community, and changed the names of the winners on the way to standardization.

This guide is for engineers who need to recognize these algorithms in code, choose parameter sets, and explain the trade-offs to the rest of their team. It deliberately skips the mathematics beyond what you need to make decisions.

## Two jobs, three standards

Public-key cryptography does two different jobs in almost every system, and the post-quantum standards split along the same line.

| Job | Classical algorithms today | Post-quantum replacement |
|---|---|---|
| **Key establishment**: agree on a secret over an open channel | RSA key transport, Diffie-Hellman, ECDH, X25519 | **ML-KEM** (FIPS 203) |
| **Digital signatures**: prove who produced or approved something | RSA (PKCS#1, PSS), ECDSA, EdDSA, DSA | **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205), LMS and XMSS (SP 800-208) |

Symmetric cryptography (AES, ChaCha20, SHA-2, SHA-3, HMAC) is not replaced. It is affected far less by quantum computers, as explained in [Shor, Grover and why AES-256 survives](/shorbreak/blog/shor-grover-symmetric-cryptography/).

## ML-KEM (FIPS 203): the new key exchange

**ML-KEM**, the Module-Lattice-Based Key-Encapsulation Mechanism, was submitted to the competition as CRYSTALS-Kyber. Its security rests on the Module Learning With Errors problem: recovering a secret vector from noisy linear equations over a structured lattice. No efficient classical or quantum algorithm is known for it.

A KEM is not a drop-in replacement for Diffie-Hellman, and the difference matters when you read code. It has three operations:

- `KeyGen` creates an encapsulation key (public) and a decapsulation key (private).
- `Encaps` takes the encapsulation key and returns a ciphertext plus a fresh 32-byte shared secret.
- `Decaps` takes the ciphertext and the decapsulation key and returns the same shared secret.

In Diffie-Hellman both parties contribute a public value symmetrically. In a KEM one party publishes a key and the other "wraps" a secret for it. Protocols such as TLS 1.3 adapt easily, because the client's key share becomes the encapsulation key and the server's reply becomes the ciphertext. Custom protocols that assumed a symmetric exchange need redesign, not renaming.

ML-KEM also performs *implicit rejection*: decapsulating a malformed ciphertext returns a pseudorandom value instead of an error, which closes off a family of chosen-ciphertext attacks.

| Parameter set | NIST security category | Encapsulation key | Decapsulation key | Ciphertext |
|---|---|---|---|---|
| ML-KEM-512 | 1 | 800 bytes | 1,632 bytes | 768 bytes |
| **ML-KEM-768** | **3** | **1,184 bytes** | **2,400 bytes** | **1,088 bytes** |
| ML-KEM-1024 | 5 | 1,568 bytes | 3,168 bytes | 1,568 bytes |

For comparison, an X25519 public key is 32 bytes. ML-KEM is fast, often faster than elliptic-curve Diffie-Hellman in CPU time. Its cost is size on the wire, roughly a kilobyte in each direction.

## ML-DSA (FIPS 204): the general-purpose signature

**ML-DSA**, the Module-Lattice-Based Digital Signature Algorithm, was submitted as CRYSTALS-Dilithium. It is built on the same family of lattice problems as ML-KEM and is the default choice for most new signature use: TLS certificates, document signing, authentication tokens and software artifacts.

| Parameter set | NIST security category | Public key | Private key | Signature |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1,312 bytes | 2,560 bytes | 2,420 bytes |
| **ML-DSA-65** | **3** | **1,952 bytes** | **4,032 bytes** | **3,309 bytes** |
| ML-DSA-87 | 5 | 2,592 bytes | 4,896 bytes | 4,627 bytes |

An Ed25519 signature is 64 bytes and an ECDSA P-256 signature is about 64 to 72. ML-DSA signatures are around forty to seventy times larger. Verification is fast and signing is reasonable, so the practical constraints are bandwidth, storage and fixed-size fields in protocols and databases.

Three details are worth knowing before you integrate it:

- **Hedged by default.** FIPS 204 signs with fresh randomness mixed into the process, which protects against fault and side-channel attacks. A deterministic variant exists for environments without a good random source.
- **Context strings.** Callers can bind a signature to a context of up to 255 bytes, so a signature produced for one purpose cannot be replayed in another.
- **Pure and pre-hash modes.** "Pure" ML-DSA signs the message itself. *HashML-DSA* signs a hash of it, which helps when the message is huge or streamed, but the two are not interchangeable: a verifier must know which one was used.

## SLH-DSA (FIPS 205): the conservative signature

**SLH-DSA**, the Stateless Hash-Based Digital Signature Algorithm, was submitted as SPHINCS+. Its security depends only on the properties of the underlying hash function. That is the most conservative assumption in the whole portfolio. If lattice cryptography were ever weakened, SLH-DSA would be unaffected.

The price is size and speed:

| Parameter set | Public key | Signature |
|---|---|---|
| SLH-DSA-SHA2-128s (small) | 32 bytes | 7,856 bytes |
| SLH-DSA-SHA2-128f (fast) | 32 bytes | 17,088 bytes |
| SLH-DSA-SHA2-256s | 64 bytes | 29,792 bytes |
| SLH-DSA-SHA2-256f | 64 bytes | 49,856 bytes |

There are twelve parameter sets: SHA-2 or SHAKE, at three security levels, each in a "small" variant (shorter signatures, slow signing) and a "fast" variant. SLH-DSA fits roots of trust, firmware and long-lived signatures that are verified rarely and must hold for decades. It is a poor fit for TLS handshakes.

## LMS and XMSS (SP 800-208): stateful hash-based signatures

NIST SP 800-208, published in 2020, approved two *stateful* hash-based schemes: LMS and XMSS. They produce smaller signatures than SLH-DSA, but the signer must never reuse a one-time key. Losing track of that state, for example by restoring a signing server from a backup, can break security completely.

That makes them suitable where signing is rare and tightly controlled, above all firmware and software signing. CNSA 2.0 requires LMS or XMSS for that purpose in US National Security Systems. They should not be used for general-purpose signing.

## What is coming next

- **FN-DSA**, based on Falcon, is being standardized as FIPS 206. It offers much smaller signatures than ML-DSA (about 666 bytes at the lowest level) at the cost of a far more delicate implementation that relies on floating-point arithmetic.
- **HQC** was selected in March 2025 as a second KEM. It is based on error-correcting codes rather than lattices, so it provides a fallback if a weakness in lattice problems is ever found. NIST expects to finalize it around 2027.
- A separate NIST process is evaluating **additional signature schemes** with different trade-offs.

None of these change what you should deploy today. They are hedges, and code that is [crypto-agile](/shorbreak/blog/gate-quantum-vulnerable-code-in-ci/) will be able to adopt them without another inventory.

## Choosing a parameter set

| Situation | Recommendation |
|---|---|
| General-purpose services and products | ML-KEM-768 and ML-DSA-65 (NIST category 3) |
| US National Security Systems, or customers who follow CNSA 2.0 | ML-KEM-1024 and ML-DSA-87 |
| Firmware and software signing | LMS or XMSS with careful state management, or SLH-DSA |
| Long-lived roots of trust | SLH-DSA or ML-DSA-87 |
| Constrained devices | ML-KEM-512 and ML-DSA-44 only when size truly forbids the larger sets, and never under CNSA 2.0 |
| Network protocols during the transition | Hybrids: X25519MLKEM768 in TLS, mlkem768x25519-sha256 in SSH |

The category numbers compare each set with the cost of breaking a symmetric primitive. Category 1 is as hard as recovering an AES-128 key by exhaustive search, category 3 as AES-192 and category 5 as AES-256. Category 3 is the usual default because it leaves a comfortable margin against future cryptanalysis at a moderate size.

## Recognizing them in code

During the competition the algorithms had other names, and older libraries still use them. If you are auditing code or dependencies, look for all of these:

- `Kyber512`, `Kyber768`, `Kyber1024` correspond to ML-KEM-512, -768 and -1024, although the final standard is not byte-compatible with every pre-standard version.
- `Dilithium2`, `Dilithium3` and `Dilithium5` correspond to ML-DSA-44, -65 and -87.
- `SPHINCS+` corresponds to SLH-DSA.
- `X25519Kyber768Draft00` is the pre-standard TLS hybrid. It should be updated to `X25519MLKEM768`.

Shorbreak's catalog maps all of these names, plus the standard OIDs, to the final algorithms. It reports pre-standard hybrids as something to update, not as vulnerabilities. You can list the catalog with:

```bash
shorbreak kb algorithms
```

## The short version

ML-KEM replaces how you agree on keys. ML-DSA replaces how you sign, with SLH-DSA, LMS and XMSS for the cases where a conservative hash-based scheme is worth the size. The parameter sets with "768" and "65" in their names are the sensible default. Everything else is a deliberate exception you should be able to justify.

The standards are final. What remains is the engineering: finding every place your systems use RSA and elliptic curves today, which is the subject of [Why grep can't find your cryptography](/shorbreak/blog/why-grep-cannot-find-your-cryptography/).

*Further reading in the manual: [The post-quantum standards](/shorbreak/docs/concepts/standards/), [Algorithm catalog](/shorbreak/docs/reference/algorithms/).*
