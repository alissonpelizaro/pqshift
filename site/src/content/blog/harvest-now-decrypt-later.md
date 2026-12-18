---
title: "Harvest now, decrypt later: the quantum attack that has already started"
description: "Why traffic recorded today is already exposed to a future quantum computer, how Mosca's inequality turns that into a date for your own data, and where a migration should start."
date: 2026-12-17
order: 1
tags: ["Threat model", "Harvest now, decrypt later", "Mosca's inequality", "Key exchange"]
image:
  src: /blog/harvest-now-decrypt-later.jpg
  alt: "Inside a robotic tape library at NERSC: walls of tape cartridges receding into the dark."
  credit: "Derrick Coetzee"
  license: "CC0 1.0"
  licenseUrl: "https://creativecommons.org/publicdomain/zero/1.0/"
  source: "https://commons.wikimedia.org/wiki/File:Interior_of_StorageTek_tape_library_at_NERSC_(1).jpg"
---

Most security threats need the attacker to act at the moment of the attack. This one does not. An adversary who records your encrypted traffic today can store it, wait, and decrypt it once a cryptographically relevant quantum computer exists. The decryption happens later. The exposure happens now, every time a session is negotiated with classical key exchange.

That is the whole idea behind *harvest now, decrypt later* (HNDL), and it is why the post-quantum migration is not a problem for the year a quantum computer appears. It is a problem for the data you are sending this afternoon.

## What a recorded session gives away

A TLS 1.3 connection protects application data with a symmetric cipher such as AES-GCM or ChaCha20-Poly1305. Those are not the weak link. The weak link is how both sides agree on the symmetric keys: an ephemeral elliptic-curve Diffie-Hellman exchange, usually X25519 or P-256, whose public halves travel in the clear in the handshake.

Today nobody can turn those public values into the shared secret. Shor's algorithm, run on a large enough quantum computer, can. With the shared secret, the attacker re-derives the traffic keys through the same key schedule the endpoints used and decrypts every record in the capture. Nothing about the connection needs to be live.

Two common reassurances do not help here:

- **Forward secrecy.** Ephemeral keys protect past sessions if a *long-term* private key leaks. They do nothing against an attacker who can solve the discrete logarithm of each ephemeral key from the transcript itself.
- **Strong symmetric ciphers.** AES-256 remains fine against quantum attacks. It does not matter when the key that feeds it can be recomputed.

The same reasoning applies to RSA key transport, finite-field Diffie-Hellman, SSH key exchange, IKE in IPsec VPNs and any custom protocol that establishes keys with RSA or elliptic curves. If the handshake can be recorded, it can be harvested.

## Why "later" keeps getting closer

No machine today can run Shor's algorithm against a 2048-bit RSA modulus or a 256-bit elliptic curve. What has changed is the estimated size of the machine that could.

In 2019, Craig Gidney and Martin Ekerå estimated that factoring RSA-2048 would take about 20 million noisy qubits running for roughly eight hours. In 2025, Gidney published a revised estimate of fewer than one million noisy qubits running for under a week. Hardware has not caught up with either number, but the target moved by more than an order of magnitude through better algorithms and error-correction engineering alone, not through any breakthrough in physics.

Nobody can give you the year. Expert surveys, such as the annual *Quantum Threat Timeline* report from the Global Risk Institute, put a meaningful probability on a cryptographically relevant quantum computer within the next ten to fifteen years. That range is the honest answer, and it is enough to plan with, because the decision does not depend on knowing the date precisely. It depends on comparing that date with two numbers you do know.

## Mosca's inequality: the arithmetic of being late

Michele Mosca framed the question as a single inequality. Let:

- **X** be how many years your data must stay confidential (its *shelf life*),
- **Y** be how many years your migration will take, and
- **Z** be how many years remain until a cryptographically relevant quantum computer exists.

If **X + Y > Z**, data you protect with classical key exchange today will still need to be secret after it becomes readable. You are already late, and the only question is by how much.

Plug in conservative numbers, Z = 10 and Y = 5:

| Data | Shelf life (X) | X + Y | Exposed today? |
|---|---|---|---|
| Session tokens, one-time codes | days | ≈ 5 | No |
| Card payment data | 2–7 years | 7–12 | Borderline |
| Source code and trade secrets | 10+ years | 15+ | Yes |
| Health records | 30+ years | 35+ | Yes |
| Identity documents, genomic data | lifetime | lifetime | Yes |
| Diplomatic and intelligence traffic | 50+ years | 55+ | Yes |

The table makes one thing obvious: the question "when will a quantum computer arrive?" matters much less than "how long must this particular data stay secret?". A migration that takes five years and data that must stay private for thirty puts you on the wrong side of the inequality even if the most optimistic forecast is right.

There is a second consequence. Y is not fixed. Large organizations routinely discover that their migration takes longer than planned, because the cryptography is spread across thousands of services, libraries, appliances and vendor products. Every year of delay in *starting* is added directly to Y.

## What actually changes the equation

You cannot shrink Z, and you rarely get to shrink X. What you can do is stop new data from joining the harvest.

The fastest lever is **hybrid key exchange**: combining a classical algorithm with ML-KEM, the post-quantum key encapsulation mechanism standardized in FIPS 203, so that the session stays secure if either one holds. In TLS 1.3 that is the `X25519MLKEM768` group; in OpenSSH it is `mlkem768x25519-sha256`. Major browsers, OpenSSL 3.5, BoringSSL and Go 1.24 or later already offer the TLS hybrid by default, and OpenSSH 10.0 made the SSH hybrid its default.

That means a large part of the fix is not a rewrite. It is a version upgrade or a configuration line, on the endpoints that carry long-lived data. We cover the details in [Hybrid key exchange, explained](/shorbreak/blog/hybrid-key-exchange-x25519mlkem768/).

Two caveats keep this honest:

1. **Hybrid key exchange protects new sessions only.** Anything already recorded stays recorded. Every month before the switch is another month in the archive.
2. **It does nothing for signatures.** Certificates, code signing and firmware verification migrate on a different, slower clock, with a different threat: forgery, not decryption. See [Trust now, forge later](/shorbreak/blog/certificates-and-signatures-trust-now-forge-later/).

## Where to start, concretely

The work is not "migrate everything". It is "migrate what is exposed, in the order the arithmetic says".

**1. Find out what your endpoints negotiate.** Configuration files describe intent; handshakes describe reality. Load balancers, CDNs and old appliances often negotiate something else entirely.

```bash
shorbreak probe tls api.example.com records.example.com:8443
shorbreak probe ssh bastion.example.com
```

**2. Give the scanner the numbers from Mosca's inequality.** A finding in a service that stores thirty-year health records and faces the internet is not the same finding in a batch job that moves short-lived tokens between two internal services. Describe that once:

```yaml
# shorbreak.yaml
context:
  years-to-crqc: 10
  migration-years: 5
  assets:
    - name: records-api
      paths: ["services/records/**"]
      endpoints: ["records.example.com:443"]
      data: [pii, phi]
      retention-years: 30
      exposure: internet
```

With that context Shorbreak scores every finding from 0 to 100 and adds weight when X + Y > Z for that asset. Findings scoring 75 or more land in **P1**: exposed today, fix in the current planning cycle. The [risk scoring](/shorbreak/docs/concepts/risk-scoring/) page lists every factor.

**3. Inventory the rest of the estate.** Key exchange on the network is the urgent part, but the long part is everything else: libraries pinned to versions without ML-KEM, certificates valid past 2030, hard-coded curve lists, keys in Terraform state.

```bash
shorbreak init
shorbreak scan . -v
```

**4. Turn on hybrids where the stack already supports them.** For nginx, Apache, HAProxy and OpenSSH, `shorbreak fix .` prints the configuration diff, with its preconditions stated, and `--write` applies it.

## The uncomfortable summary

Harvest now, decrypt later is unusual because the attack and the damage are separated by years, and the attacker's half of the work is already cheap. Storage is inexpensive, traffic is easy to copy at scale, and the decryption step can wait.

Nobody knows the exact year a quantum computer will read today's captures. Everyone can calculate whether their own data will still matter in that year. For a large share of the data organizations hold, it will. The practical response is to stop feeding the archive, starting with the connections that carry the longest-lived secrets, and to keep a dated, measurable inventory of everything else.

*Further reading in the manual: [The quantum threat to cryptography](/shorbreak/docs/concepts/quantum-threat/), [Probing live endpoints](/shorbreak/docs/guides/probing/), [Describing your systems for risk](/shorbreak/docs/guides/risk-context/).*
