# 0005. Limit automatic fixes to configuration

- Status: Accepted
- Date: 2026-12-17

## Context

Migrating application code from RSA or ECDH to ML-KEM or ML-DSA changes protocols, key sizes, storage formats and interoperability. No tool can make that change safely without understanding the system. Enabling hybrid key exchange in TLS and SSH configuration, however, is mechanical, keeps classical fallbacks, and protects traffic against harvest-now-decrypt-later right away.

## Decision

`shorbreak fix` edits configuration only: nginx, Apache, HAProxy, OpenSSH, Go `tls.Config.CurvePreferences` and `go.mod` `godebug` settings that disable ML-KEM. It always:

- puts the hybrid group first and keeps the existing classical groups as a fallback;
- states the version each change requires (OpenSSL 3.5+, OpenSSH 9.9+, Go 1.24+);
- prints a diff and writes nothing unless `--write` is given;
- is idempotent, and a rescan shows the result.

## Consequences

- The fastest risk reduction, against traffic recorded today, is one command away.
- Application code findings come with replacement guidance and library versions, not automatic rewrites.
- A fix applied to a server whose OpenSSL or OpenSSH is too old can prevent it from starting. The preconditions are printed in the diff for this reason.
