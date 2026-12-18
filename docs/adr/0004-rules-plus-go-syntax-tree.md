# 0004. Declarative rules for most languages, a syntax tree for Go

- Status: Accepted
- Date: 2026-12-17

## Context

Full semantic analysis of nine languages would need nine compilers or parsers. Text search alone produces false positives in comments, strings and unrelated identifiers.

## Decision

- Go is analyzed with `go/ast`, using import-resolved selectors. Constants that are only compared (`case tls.CurveP256:`, `==`, `!=`) are not reported.
- Other languages use declarative YAML rules. These are Go regular expressions applied after comments are blanked out, gated on the imports present in the file. They can extract key sizes and curves from nearby lines.
- Quality is measured, not assumed. A labelled corpus (`bench/`) with precision and recall gates runs in CI.

## Consequences

- New languages and APIs can be added by contributors without touching engine code.
- Algorithm names held in variables or behind import aliases can be missed. Such misses are documented as false negatives in the benchmark until deeper analysis lands.
- Rule quality is visible in every pull request through the benchmark results.
