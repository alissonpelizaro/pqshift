## What and why

<!-- What does this change, and why is it needed? Link the issue if there is one. -->

## Detection changes

<!-- If detection or severity changes: scan output before and after, and the benchmark result (go test -run TestCorpus -v ./bench/). Delete this section otherwise. -->

## Checklist

- [ ] Conventional Commit title, for example `feat(source): detect Kotlin KeyAgreement`
- [ ] `gofmt -l .` prints nothing, and `go vet ./...` and `go test ./...` pass
- [ ] New rules or catalog entries have labelled corpus lines or release-note links
- [ ] Documentation in `site/src/content/docs/` updated if behavior changed
