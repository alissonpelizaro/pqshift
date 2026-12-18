---
title: "Trust now, forge later: the slow migration of certificates and signatures"
description: "Quantum computers threaten signatures differently from encryption. Why certificates, firmware and long-lived roots still need planning now, what ML-DSA, SLH-DSA, FN-DSA and LMS cost in bytes, and how to find the signatures that matter most."
date: 2026-12-17
order: 7
tags: ["Signatures", "PKI", "Certificates", "ML-DSA"]
image:
  src: /blog/certificates-and-signatures-trust-now-forge-later.jpg
  alt: "A sixteenth-century letter on aged paper, with a signature and the remains of a red wax seal."
  credit: "Alonso de Laloo, secretary of Philip II of Spain"
  license: "Public domain"
  source: "https://commons.wikimedia.org/wiki/File:Reward_letter_of_King_Philip_II_of_Spain_to_family_of_Balthasar_Gerards,_1590_-_was_seal.jpg"
---

Most writing about the quantum threat focuses on encryption, and for good reason: traffic recorded today can be [decrypted later](/shorbreak/blog/harvest-now-decrypt-later/). Signatures face a different threat, and that leads many teams to put them off entirely. That is a mistake, but a subtle one.

## A different threat model

A digital signature proves who produced something and that it has not changed since. Shor's algorithm breaks RSA, ECDSA and Ed25519 signatures the same way it breaks key exchange: it recovers the private key from the public key.

The difference is **when** the attack has to happen:

- **Encryption** can be attacked retroactively. An adversary records ciphertext now and decrypts it once a quantum computer exists.
- **Signatures** are attacked at the time of use. A forged signature is only useful if someone accepts it. That means after a cryptographically relevant quantum computer exists, and while the forged key is still trusted.

So there is no "harvest now, forge later" for a signature on a message that nobody will check again. But that phrase hides the real risk: **anything that is still trusted when the quantum computer arrives can be forged**. The question for each signature is how long its key stays trusted, and how long it takes to replace it.

## The signatures that live longest

Some signing keys are replaced every few months. Others last decades:

- **Root certificate authorities.** Root certificates are often valid for 20 to 25 years. A root's public key is public by design, so a quantum attacker would have everything needed to derive the private key and issue certificates for any name.
- **Firmware and secure boot.** Many devices verify firmware against a public key burned into ROM or one-time-programmable fuses. If the device stays in service for 15 years, the signature scheme has to be safe for 15 years, because it cannot be changed in the field.
- **Code signing and software updates.** An attacker who can forge an update signature can ship malware through the official channel.
- **Long-term documents.** Contracts, land records, archived logs and audit evidence must stay verifiable for decades.
- **Identity infrastructure.** SAML and OIDC signing keys, SSH host keys and the CAs that issue client certificates.

For these, the migration time is the problem. Replacing a root of trust takes years of coordination between CAs, browsers, operating systems, HSM vendors and device makers. That is why CNSA 2.0 asks for software and firmware signing to prefer post-quantum algorithms immediately, and to use them exclusively by 2030, earlier than most other categories.

## The replacements, and what they cost in bytes

NIST has three signature standards, plus one recommendation for stateful hash-based schemes:

| Algorithm | Standard | Public key | Signature | Notes |
|---|---|---|---|---|
| RSA-2048 | classical | 256 B | 256 B | Quantum-vulnerable |
| ECDSA P-256 | classical | 64 B | ~64 B | Quantum-vulnerable |
| Ed25519 | classical | 32 B | 64 B | Quantum-vulnerable |
| ML-DSA-44 | FIPS 204 | 1,312 B | 2,420 B | Lattice-based, general purpose |
| ML-DSA-65 | FIPS 204 | 1,952 B | 3,309 B | NIST's usual default |
| ML-DSA-87 | FIPS 204 | 2,592 B | 4,627 B | CNSA 2.0 choice |
| SLH-DSA-128s | FIPS 205 | 32 B | 7,856 B | Hash-based, conservative, slow to sign |
| FN-DSA-512 | FIPS 206 (in progress) | 897 B | ~666 B | Compact, but tricky to implement safely |
| LMS / XMSS | SP 800-208 | ~60 B | ~1–3 KB | Stateful: a key must never sign twice with the same state |

Two patterns stand out:

- **ML-DSA is the workhorse.** It is fast and simple to implement correctly, but its keys and signatures are 20 to 70 times larger than ECDSA's.
- **Hash-based schemes are the conservative choice.** Their security rests only on hash functions. SLH-DSA is stateless but has large signatures; LMS and XMSS are smaller but require strict state management, typically inside an HSM. That trade-off fits firmware signing well: few signatures, a controlled signer and verification on constrained devices. CNSA 2.0 names LMS and XMSS for exactly that use.

The difference is easy to see on disk. A self-signed test certificate generated with OpenSSL 3.5 or later is 570 bytes of PEM with an ECDSA P-256 key, and **7,509 bytes** with ML-DSA-65:

```bash
openssl req -x509 -newkey ML-DSA-65 -keyout lab.key -out lab.crt \
  -days 30 -subj "/CN=pq-lab" -noenc
```

## Why size matters for TLS

A TLS handshake carries more signatures than people expect: the leaf certificate's public key and the signature on it, the intermediate certificate's key and its signature, the server's CertificateVerify signature, and usually two or more Certificate Transparency timestamps, each signed.

Replace all of those with ML-DSA-44 and the handshake carries roughly 15 KB of keys and signatures instead of 1 to 2 KB. That is beyond the typical initial TCP congestion window of about 14 KB, which costs an extra round trip on many connections, and it is a lot for constrained networks.

The web PKI community is working on this in several ways:

- **Mixing algorithms.** Not every signature in the chain needs the same scheme. For example, a compact scheme can sign rarely changing intermediates.
- **Changing the structure.** Merkle Tree Certificates, an IETF proposal now being trialled, replace most per-certificate signatures with a short inclusion proof.
- **Not sending what the client already has.** Mechanisms that let clients signal which intermediates they already trust, so the server does not need to send them.

This is the main reason authentication on the public web is migrating later than key exchange. No browser can switch its root program alone.

## Composite or pure?

During the transition, many organizations want both classical and post-quantum assurance, just as with hybrid key exchange. The IETF LAMPS working group defines two approaches for X.509:

- **Pure ML-DSA certificates**, where ML-DSA is the only algorithm.
- **Composite signatures**, where one certificate carries an ML-DSA key plus an RSA or ECDSA key, and a signature is valid only if both parts verify.

Composite signatures help in regulated environments that need a validated classical algorithm alongside the new one. Pure ML-DSA is simpler and is where most ecosystems will end up. For internal PKI you control, pick one and test it end to end: issuance, chain validation, revocation, HSM support, monitoring and every client library involved. Support is arriving quickly. OpenSSL 3.5 handles ML-DSA and SLH-DSA, and Go 1.27 adds `crypto/mldsa` with ML-DSA certificates. The slowest component in your chain decides the date.

## Shorter certificates help

The CA/Browser Forum has voted to shorten the maximum lifetime of public TLS certificates: 200 days from March 2026, 100 days from March 2027 and 47 days from March 2029. This is good news for the migration. When certificate renewal is fully automated and frequent, changing the algorithm becomes a configuration change in the issuance pipeline, not a project. Teams that still renew certificates by hand have the most to gain from automating now.

## Finding the signatures that matter

A signature inventory needs more than an algorithm name. It needs to know what the key protects and how long it stays trusted. Shorbreak reports these separately:

- `PQS002 Quantum-vulnerable signature` for signing code, such as RSA or ECDSA sign and verify calls, JWT algorithms and SSH host keys;
- `PQS003 Certificate with a quantum-vulnerable key`, with subject, issuer and validity read from PEM and DER files (PKCS#12 and Java keystores are flagged for review with `keytool` or `openssl`);
- `PQS004 Quantum-vulnerable key material` for private and public keys at rest.

```bash
shorbreak scan . --engines certs
shorbreak probe tls api.example.com:443   # also reads the served chain
```

Certificates that remain valid after the 2030 deprecation date are flagged, and certificate authorities get extra weight in the risk score. For the at-risk-today calculation, Shorbreak uses Mosca's inequality with the certificate's remaining validity as the shelf life when it is longer than the configured retention period. A root CA valid until 2045 is at risk today even if it signs nothing confidential.

## A practical order of work

1. **Inventory every signing key, its owner and its trust lifetime.** Start with roots, firmware keys and code-signing keys.
2. **Automate certificate issuance and renewal** everywhere you can. This is useful today and is a precondition for an algorithm change.
3. **Choose your post-quantum schemes by use:** ML-DSA for general signing, LMS or XMSS for firmware where state can be managed, SLH-DSA where you want the most conservative assumptions.
4. **Build a test PKI** with ML-DSA (pure or composite) and run real clients against it.
5. **Ask vendors** about post-quantum signature support for HSMs, secure elements, boot ROMs and update mechanisms. For devices you buy now, this decides whether they can be trusted for their whole service life.

Signatures do not need to be migrated first. But the long-lived ones need to be planned first, because they are the ones you cannot replace in a hurry.

*Further reading in the manual: [The post-quantum standards](/shorbreak/docs/concepts/standards/), [Regulatory timelines](/shorbreak/docs/concepts/timelines/), [Risk scoring](/shorbreak/docs/concepts/risk-scoring/).*
