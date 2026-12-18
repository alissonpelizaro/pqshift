# 0003. Prioritize findings with Mosca's inequality

- Status: Accepted
- Date: 2026-12-17

## Context

Most scanners find hundreds of quantum-vulnerable usages. Severity by algorithm alone ranks an RSA key protecting 30-year medical records the same as one protecting a five-minute session token. Teams need an order of work they can defend.

## Decision

Each finding gets a priority (P1–P4) based on Mosca's inequality *X + Y > Z*:

- *X* is how long the protected data must stay secret, from the asset's retention.
- *Y* is the migration time.
- *Z* is the estimated number of years until a cryptographically relevant quantum computer exists.

The score is then weighted by the asset's exposure (internet, internal, offline), its data labels, the usage (key exchange is harvestable today, signatures are forgeable later), and the detection confidence. Users declare assets and defaults in `shorbreak.yaml`. Without a configuration, conservative defaults apply (*Z* = 10, *Y* = 5).

## Consequences

- P1 means "exposed to harvest-now-decrypt-later today". This statement can be explained to non-specialists.
- The estimate of *Z* is uncertain. It is a configuration value, not a constant, and the documentation cites the public estimates.
- Severity (from the policy profile) and priority (from risk) stay separate. CI gates on severity, and teams plan work by priority.
