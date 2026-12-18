# 0002. Use the CycloneDX CBOM as the inventory format

- Status: Accepted
- Date: 2026-12-17

## Context

Organizations need a cryptographic inventory that outlives a single scan. They compare it release over release, feed it to asset and risk tools, and hand it to auditors. A proprietary JSON shape would lock that history into Shorbreak.

## Decision

The canonical inventory is a **CycloneDX 1.6 CBOM**, with `cryptographic-asset` components, `cryptoProperties` (algorithm primitive, parameter set, curve, classical and NIST quantum security levels, certificate properties) and occurrence evidence. Shorbreak-specific data (severity, priority, category, suppression counts) goes into namespaced `shorbreak:` properties. `shorbreak diff` works on CBOMs, not on internal state.

SARIF 2.1.0 is the format for code scanning, and the JSON output carries the complete result. Both CycloneDX and SARIF are validated against their official schemas in the test suite.

## Consequences

- Any CycloneDX-aware tool can read the inventory.
- Suppressed findings stay in the CBOM, counted per asset, because an inventory must be complete even when a finding is accepted.
- The CBOM specification still evolves. Schema validation in CI catches regressions when the specification changes.
