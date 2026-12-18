# Architecture decision records

Decisions that shape detection, scoring, outputs or the CLI are recorded here, one file per decision, numbered in order. Each record states the context, the decision and its consequences. A superseded record stays in place, with a link to the record that replaces it.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-single-static-binary.md) | Ship a single static Go binary | Accepted |
| [0002](0002-cyclonedx-cbom-as-inventory.md) | Use the CycloneDX CBOM as the inventory format | Accepted |
| [0003](0003-mosca-risk-priority.md) | Prioritize findings with Mosca's inequality | Accepted |
| [0004](0004-rules-plus-go-syntax-tree.md) | Declarative rules for most languages, a syntax tree for Go | Accepted |
| [0005](0005-fix-configuration-only.md) | Limit automatic fixes to configuration | Accepted |
