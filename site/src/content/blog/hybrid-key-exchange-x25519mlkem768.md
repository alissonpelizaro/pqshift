---
title: "Hybrid key exchange in practice: X25519MLKEM768 in TLS and SSH"
description: "Why the first post-quantum step is a hybrid, what X25519MLKEM768 does on the wire, which servers and libraries support it, the exact configuration lines for nginx, Apache, HAProxy, OpenSSH and Go, and what can break."
date: 2026-12-17
order: 6
tags: ["TLS", "SSH", "Hybrid key exchange", "ML-KEM"]
image:
  src: /blog/hybrid-key-exchange-x25519mlkem768.jpg
  alt: "A bundle of glowing optical fibres on display at the Science Museum in London."
  credit: "Syced"
  license: "CC0 1.0"
  licenseUrl: "https://creativecommons.org/publicdomain/zero/1.0/"
  source: "https://commons.wikimedia.org/wiki/File:Fujikura_optic_fiber_at_Science_Museum.jpg"
---

Most of a post-quantum migration is slow: signatures, certificates, hardware, firmware and protocols that change on multi-year cycles. One part is fast, cheap and already deployed at internet scale: **hybrid key exchange**. If you protect data in transit that must stay confidential for more than a few years, it is the first change to make, because it is the only one that stops [harvest-now-decrypt-later](/shorbreak/blog/harvest-now-decrypt-later/) collection for new traffic.

## Why a hybrid and not ML-KEM alone

A hybrid key exchange runs two key agreements in the same handshake, one classical and one post-quantum, and derives the session keys from both shared secrets. An attacker has to break both to recover the traffic.

That sounds like belt and braces, and it is, for a good reason. ML-KEM (FIPS 203) is young as deployed cryptography. In 2022, SIKE, a post-quantum candidate that had reached the fourth round of NIST's process, was broken in about an hour on a single laptop core, with *classical* mathematics. ML-KEM rests on a much better-studied problem, and nobody expects the same fate. But a hybrid means that if it happened, you would fall back to today's security, not to none.

The cost is small: a few kilobytes per handshake and microseconds of computation. ML-KEM is faster than X25519 in many implementations.

## What X25519MLKEM768 does on the wire

In TLS 1.3, the hybrid is simply a new **named group**, code point `0x11EC`. Nothing else in the protocol changes.

| | Classical X25519 | X25519MLKEM768 |
|---|---|---|
| Client key share | 32 bytes | 1,216 bytes (ML-KEM-768 encapsulation key 1,184 + X25519 32) |
| Server key share | 32 bytes | 1,120 bytes (ML-KEM-768 ciphertext 1,088 + X25519 32) |
| Shared secret | 32 bytes | 64 bytes, fed into the normal TLS key schedule |

The ML-KEM part comes first in the concatenation. That ordering puts the FIPS-approved component first, which lets validated modules treat the result under NIST's rules for combined shared secrets. Two related groups use NIST curves instead of X25519: `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. The second one matches CNSA 2.0's parameter choices.

SSH works the same way with its own names: `sntrup761x25519-sha512` (an earlier hybrid with NTRU Prime, default since OpenSSH 9.0) and `mlkem768x25519-sha256` (added in OpenSSH 9.9 and the default since OpenSSH 10.0).

## Who already speaks it

- **Browsers.** Chrome has negotiated X25519MLKEM768 by default since version 131, after an earlier run with a pre-standard Kyber draft. Other major browsers and operating system TLS stacks have followed.
- **Go.** `crypto/tls` offers X25519MLKEM768 by default from **Go 1.24**. Go 1.26 adds SecP256r1MLKEM768 and SecP384r1MLKEM1024.
- **OpenSSL 3.5** supports ML-KEM and includes X25519MLKEM768 in the default TLS groups. BoringSSL and AWS-LC support it too.
- **Rust.** rustls supports it with the aws-lc-rs provider.
- **OpenSSH 10.0** uses `mlkem768x25519-sha256` by default, and OpenSSH 10.1 warns when a connection falls back to a key exchange that is not post-quantum.

The practical result is that the client side of the internet is largely ready. The gap is on the server side: proxies, load balancers and services that pin a list of classical groups, or that run on an older library.

## The configuration lines

The pattern is the same everywhere: **put the hybrid first and keep the classical groups as fallback** for clients that do not support it yet.

**nginx** (built with OpenSSL 3.5 or later):

```nginx
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

**Apache httpd** (linked against OpenSSL 3.5 or later):

```apache
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

**HAProxy** (built with OpenSSL 3.5 or later, or AWS-LC):

```haproxy
global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```

**OpenSSH** server (`sshd_config`):

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

**Go** needs the opposite advice: on Go 1.24 or later, the best configuration is usually *no* configuration. This common hardening line disables the post-quantum default:

```go
// Pins classical curves and turns off X25519MLKEM768.
CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
```

Either delete it, or put the hybrid in the list:

```go
CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
```

Also check for `GODEBUG=tlsmlkem=0`, as an environment variable or as a `godebug` line in `go.mod`, which switches the default off for the whole binary.

## Let a tool make the edits

Shorbreak finds these lines in a repository and proposes the change as a diff. It writes nothing until you ask it to:

```bash
shorbreak fix .            # show the diffs and their preconditions
shorbreak fix . --write    # apply them
```

On the example service, it produces three edits. Each comes with the precondition that matters:

```text
# deploy/nginx.conf: Put a post-quantum hybrid group first; classical groups stay as fallback.
# requires: nginx built with OpenSSL 3.5+ (check `nginx -V`); older OpenSSL rejects the unknown
#  group and nginx will not start
-    ssl_ecdh_curve      X25519:prime256v1;
+    ssl_ecdh_curve      X25519MLKEM768:X25519:prime256v1;
```

That precondition is not a formality. A group name that the linked library does not recognize makes nginx and sshd **refuse to start**. Check the library version, then validate with `nginx -t` or `sshd -t` before reloading.

Where a configuration does not name any groups at all, the effective behaviour depends on the library default. For nginx, `shorbreak fix . --add-missing` also pins the hybrid explicitly in TLS server blocks that name no groups.

## What can break

Hybrid key exchange has been deployed by default to billions of connections. The rough edges are known:

- **Larger ClientHello.** At about 1.2 KB, the key share pushes the ClientHello over a typical 1,500-byte packet, so it spans two TCP segments or QUIC packets. Some old middleboxes and servers mishandle that. Chrome's rollout surfaced a list of affected products, most of which have since been fixed. If one connection path fails while others work, suspect a TLS-inspecting appliance first.
- **An extra round trip.** If the client's first key share is not one the server accepts, the server answers with a HelloRetryRequest and the handshake takes one more round trip. Clients usually send both a hybrid and a classical share to avoid it.
- **Pinned lists in clients.** Internal clients with their own hard-coded group lists will keep negotiating classical groups even after the server is upgraded. They also need to be found and changed.
- **FIPS-validated builds.** Validated modules may restrict which groups are available. Check what your validated version supports; `SecP256r1MLKEM768` uses only NIST-approved components.

## Verify what is negotiated

Configuration describes intent. Always check the handshake:

```bash
shorbreak probe tls api.example.com:443
openssl s_client -connect api.example.com:443 -groups X25519MLKEM768 </dev/null
ssh -vv user@bastion.example.com 2>&1 | grep "kex: algorithm"
```

The Shorbreak probe offers each post-quantum group on its own, then each classical group, so it can report both "supports the hybrid" and "still allows classical fallback". It can also check many endpoints from a targets file in parallel.

## What a hybrid does not do

- **It does not protect traffic already recorded.** Anything captured before the change remains exposed to a future quantum computer.
- **It does not touch authentication.** Certificates and SSH host keys still use RSA, ECDSA or Ed25519. That is [a separate, slower migration](/shorbreak/blog/certificates-and-signatures-trust-now-forge-later/), and less urgent for confidentiality.
- **It does not cover data at rest.** Files encrypted to RSA keys, key-wrapping schemes and backups need their own plan.

It is still the best ratio of protection to effort available today. Most of the work is finding the lines that stand in the way.

*Further reading in the manual: [Fixing configuration](/shorbreak/docs/guides/fixing/), [Probing live endpoints](/shorbreak/docs/guides/probing/), [The post-quantum standards](/shorbreak/docs/concepts/standards/).*
