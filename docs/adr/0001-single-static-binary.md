# 0001. Ship a single static Go binary

- Status: Accepted
- Date: 2026-12-17

## Context

A cryptography inventory tool runs on developer laptops, in CI runners, and in restricted networks where installing language runtimes or reaching package registries is not allowed. It also reads private keys and configuration, so its own supply chain must be easy to audit.

## Decision

Shorbreak is written in Go and released as one statically linked binary (`CGO_ENABLED=0`) for Linux, macOS and Windows on amd64 and arm64. Rules and catalogs are embedded with `go:embed`. Dependencies are kept to a handful of widely used modules.

## Consequences

- There is nothing to install besides the binary, and it works offline.
- Go's standard library parses X.509, PEM, SSH and TLS, and it can perform real TLS handshakes with hybrid groups. This removes the need for OpenSSL bindings.
- Go source is analyzed with `go/ast` from the standard library (see [ADR 0004](0004-rules-plus-go-syntax-tree.md)).
- Other languages cannot be analyzed with their own compilers. This is accepted: see ADR 0004.
