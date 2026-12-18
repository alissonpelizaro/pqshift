# Contributing to Shorbreak

Thank you for helping. The most valuable contributions, in order:

1. **A snippet Shorbreak gets wrong.** Either a miss or a false alarm, from real code or configuration (redacted as needed).
2. **Catalog updates.** A library that gained ML-KEM or ML-DSA support, or a new algorithm alias.
3. **Detection rules** for languages and APIs that are not covered yet.
4. **Engine and output improvements.**

## Development setup

You need Go 1.27 or newer. Node.js 22 is needed only for the website.

```bash
git clone https://github.com/alissonpelizaro/shorbreak && cd shorbreak
go build ./cmd/shorbreak
go test ./...                         # unit tests, schema validation, benchmark gates
go test -run TestCorpus -v ./bench/   # precision and recall per area
go run ./cmd/shorbreak scan .           # Shorbreak scans itself in CI too
```

Before opening a pull request, run `gofmt -l .` (it must print nothing), `go vet ./...` and `go test -race ./...`.

## Adding a detection rule

Rules live in `internal/engines/source/data/<language>.yaml`. Each rule is a Go regular expression. It is applied after comments are blanked out and, optionally, only in files that import a given module:

```yaml
- id: python.cryptography.ecdh
  languages: [python]
  imports: [cryptography]
  pattern: '\bec\.ECDH\s*\(\s*\)'
  algorithm: ECDH
  function: key-agree
  confidence: high
  description: ECDH key agreement with pyca/cryptography.
```

The full field reference is in the [contributing guide](https://alissonpelizaro.github.io/shorbreak/docs/project/contributing/). Every new rule needs at least one labelled line in the benchmark corpus.

## Growing the benchmark corpus

The corpus lives in `bench/testdata/corpus/<area>/`. Mark what the scanner must find with an `expect:` comment on the same line:

```python
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA
```

For files that cannot carry comments (DER certificates, lockfiles), add an entry to `bench/expected.yaml`. Files under `negatives/` must produce no findings, except on lines that carry a label.

If the scanner misses your snippet, keep the label anyway. The benchmark will show the gap until someone closes it. Run `BENCH_UPDATE=1 go test ./bench/` to refresh `bench/results.json`, and commit that file with your change.

## Updating the catalogs

- `internal/kb/data/algorithms.yaml`: names, aliases, quantum status, replacements.
- `internal/kb/data/libraries.yaml`: post-quantum support per library and version. **Link the release notes** in the pull request.

## Commits and pull requests

- Work on a branch. Never push to `main`.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for branch names and messages, for example `feat(source): detect Kotlin KeyAgreement` or `fix(certs): parse PEM escaped in JSON`.
- The pull request **title** must be a Conventional Commit too: it becomes the line in the release notes and decides the version bump. The `pr-title` check fails until it matches one of the release note categories. Add the `skip-changelog` label to leave a change out of the notes.
- Keep pull requests focused. Explain *why* the change is needed. Include the scan output before and after when detection changes.
- CI runs the tests on Linux and macOS, the benchmark gates, CodeQL, OpenSSF Scorecard and a self-scan. All of them must pass.

## Website and documentation

The website and manual live in `site/` (Astro, with Pagefind for search). Reference pages are generated from the binary itself:

```bash
cd site
npm ci
npm run catalog   # regenerates rules, algorithms, libraries, categories, profiles, benchmark
npm run dev
```

Screenshots in `site/public/shots/` are real output, produced by `node scripts/screenshots.mjs`. Regenerate them rather than editing them.

## Reporting security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
