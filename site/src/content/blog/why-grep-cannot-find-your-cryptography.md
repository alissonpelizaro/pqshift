---
title: "Why grep can't find your cryptography"
description: "Algorithms hide in dependency manifests, toolchain versions, configuration defaults, certificates and live handshakes. A tour of the five places a cryptographic inventory has to look, with real examples."
date: 2026-12-17
order: 4
tags: ["Inventory", "Detection", "Source code", "Configuration"]
image:
  src: /blog/why-grep-cannot-find-your-cryptography.jpg
  alt: "A server rack overgrown with a tangle of blue, white and red network cables."
  credit: "Kim Scarborough"
  license: "CC BY-SA 2.0"
  licenseUrl: "https://creativecommons.org/licenses/by-sa/2.0/"
  source: "https://commons.wikimedia.org/wiki/File:Server_Rack_with_Spaghetti-Like_Mass_of_Network_Cables.jpg"
---

Every post-quantum migration starts with the same request: "find everywhere we use RSA and elliptic curves". Someone opens a terminal and types the obvious command.

```bash
grep -rniE "rsa|ecdsa|ecdh|x25519" .
```

The result is both too long and too short. Too long, because `rsa` appears inside *universal*, *conversation* and *traversal*, and in every comment that mentions the algorithm. Too short, because most of the cryptography that matters is never written down with its name. It is implied by a version number, inherited from a library default, negotiated by a load balancer, or stored in a certificate that nobody opens.

A useful cryptographic inventory has to look in five different places. Here is what each one hides, using the deliberately outdated example service that ships with Shorbreak.

## 1. Source code: names that are not there

Direct calls are the easy case:

```python
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

The hard cases are the ones a text search cannot resolve:

- **Aliases.** `from Crypto.PublicKey import RSA as R` followed by `R.generate(2048)`.
- **Algorithms chosen at runtime.** `KeyPairGenerator.getInstance(algorithm)`, where `algorithm` comes from configuration or a constant defined in another file.
- **Wrappers.** An internal `security` package exposes `NewSigner()`, and only its implementation knows it is ECDSA P-256.
- **Parameters that change the meaning.** The same call can be a key agreement or a signature, and the key size decides whether a finding is deprecated in 2030 or allowed until 2035.

Text search also cannot tell code from comments, or a test fixture from a production path. That is how inventories end up with thousands of entries that nobody trusts.

Shorbreak reads Go through its syntax tree, so it follows imports and types rather than strings. For Python, Java, Kotlin, Scala, JavaScript, TypeScript, C, C++ and C#, it uses rules that only fire when the relevant library is imported, and it blanks out comments before matching. On its labelled benchmark corpus it currently reports **100% precision and 98.1% recall**. The two known misses are exactly the cases above: an algorithm name held in a variable, and an import under an alias. They stay in the corpus on purpose, as regression markers.

## 2. Dependencies: the version is the algorithm

Many projects never call a cryptographic primitive directly. Their libraries do, and whether those libraries can do post-quantum cryptography depends on the version you pinned.

From the example service:

```text
# api/requirements.txt
cryptography==42.0.8
```

That release has no ML-KEM or ML-DSA API. The Python `cryptography` package added them in 47.0.0 with AWS-LC or BoringSSL backends, and in 49.0.0 for builds linked against OpenSSL 3.5 or later. The fix is an upgrade, and no source line mentions it.

Toolchains matter as much as libraries:

```text
// worker/go.mod
go 1.22
```

Go's `crypto/tls` offers the hybrid `X25519MLKEM768` by default from Go 1.24. A service built with Go 1.22 negotiates classical key exchange with every client, including clients that would have accepted a post-quantum one. Again, no line of code says "ECDH".

Other dependency signals worth knowing:

- JWT libraries imply algorithms such as RS256 and ES256 through token headers and configuration.
- Discontinued artifacts, such as `bcprov-jdk15on`, will never receive post-quantum support. The fix is a different artifact (`bcprov-jdk18on`), not a version bump.
- Lock files, not manifests, tell you what actually ships.

## 3. Certificates and keys: cryptography at rest

Certificates and private keys are cryptographic assets with their own lifetimes, and they rarely live where you expect:

- PEM blocks embedded in YAML, JSON and Kubernetes secrets, sometimes with escaped newlines;
- Java keystores and PKCS#12 bundles;
- SSH host keys and `authorized_keys` files;
- test fixtures that quietly became production defaults.

Each one has an algorithm, a key size, an issuer and an expiry date. The expiry date is critical for the migration: a certificate with an RSA-2048 key that is valid until 2032 crosses the 2030 deprecation line before it expires. A certificate authority that is trusted until 2040 is a planning problem today.

## 4. Configuration: what is said, and what is left unsaid

Servers, proxies and VPNs choose their key exchange in configuration files, and those files are full of explicit classical choices:

```nginx
# deploy/nginx.conf
ssl_ecdh_curve X25519:prime256v1;
```

```text
# deploy/sshd_config
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
```

These lines are a deliberate pin, often copied from a hardening guide written before hybrids existed. They override a modern library's defaults. The same nginx built against OpenSSL 3.5 would offer `X25519MLKEM768` on its own if this line were removed or extended.

Configuration hides cryptography in two more ways:

- **In code that looks like configuration.** The Go worker in the example sets `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}`. On Go 1.24 or later that explicit list *disables* the post-quantum default. Shorbreak reports it as `PQS007 Post-quantum default disabled`.
- **In infrastructure as code.** `customer_master_key_spec = "RSA_4096"` on an AWS KMS key in Terraform, `algorithm = "ECDSA"` in a `tls_private_key` resource, or a cert-manager `Certificate` that requests an RSA private key.

The opposite case matters too: a configuration that says *nothing* about key exchange relies on library defaults. Whether that is good news depends on the library version, which is why Shorbreak reports it separately as `PQS010 Key exchange left to library defaults`.

## 5. Live endpoints: what is actually negotiated

Configuration in a repository describes intent. The handshake describes reality, and the two drift apart behind load balancers, CDNs, service meshes and appliances that nobody has logged into for years.

```bash
shorbreak probe tls api.example.com:443
shorbreak probe ssh bastion.example.com
```

The TLS probe offers each named group one at a time and records which ones the server accepts, so it can tell "supports X25519MLKEM768" apart from "negotiates it". It also reads the certificate chain. The SSH probe lists the key exchange and host key algorithms the server offers. Probe only systems you own or are authorized to test.

## What an inventory entry needs to say

Finding the algorithm is half the work. To be useful for planning, each entry needs:

| Field | Why it matters |
|---|---|
| Algorithm and parameters | RSA-2048 and RSA-4096 have different deadlines; P-256 and ML-KEM-768 are different worlds |
| Usage | Key agreement is exposed to harvest-now-decrypt-later; signatures are exposed to forgery later |
| Location and evidence | File and line, or endpoint and port, so someone can act on it |
| Confidence | A pattern match on an alias is not the same as a resolved call in a syntax tree |
| Context | Which service, what data, how long it must stay secret, whether it faces the internet |
| Deadline and priority | What the profile says, and how urgent it is for *this* system |

That is exactly what a [cryptographic bill of materials](/shorbreak/blog/cbom-cyclonedx-cryptographic-inventory/) records, in a standard format other tools can read.

## Try it on the example

The repository includes the service used in this article. With Shorbreak [installed](/shorbreak/docs/installation/):

```bash
git clone https://github.com/alissonpelizaro/shorbreak && cd shorbreak
shorbreak scan examples/records-service -v
```

It inventories 19 cryptographic assets across Python, Go, nginx, sshd, Terraform, a PEM certificate and the dependency manifests. Four of the findings contain no algorithm name at all: the `go 1.22` directive and the pins on `cryptography`, `pyjwt` and `golang-jwt`. Two more, the worker's curve list, are only a problem because of the Go version next to them. A grep cannot see any of that.

*Further reading in the manual: [How detection works](/shorbreak/docs/concepts/detection/), [Scanning a repository](/shorbreak/docs/guides/scanning/), [Benchmark](/shorbreak/docs/project/benchmark/).*
