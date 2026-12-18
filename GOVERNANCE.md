# Governance

## Roles

- **Maintainers** review and merge pull requests, cut releases, triage issues and security reports, and decide the roadmap. Maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md).
- **Contributors** are everyone who opens an issue, a pull request or a review. No sign-up is needed.

PQShift currently has one maintainer. A contributor with a sustained record of reviewed contributions can be invited to become a maintainer by consensus of the existing maintainers. The goal is at least three maintainers from more than one organization.

## Decisions

- Day-to-day changes are decided in pull requests. One maintainer approval is needed, and the author does not count.
- Changes to detection semantics, severity policy, output formats or the CLI surface are recorded as an [architecture decision record](docs/adr/). They stay open for comment for at least seven days.
- When consensus cannot be reached, the maintainers decide by majority. With a single maintainer, the maintainer decides and records the reasoning in the ADR.

## Neutrality

PQShift recommends algorithms and libraries from public standards (NIST FIPS 203, 204 and 205, SP 800-208, NIST IR 8547, CNSA 2.0) and records each library's support with a link to its release notes. Severity and replacement guidance must cite a public source. The project does not accept sponsorship that conditions detection or recommendations.

## Releases

- Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change the CLI, the JSON output and severity policy. Each such change is listed in the [changelog](CHANGELOG.md).
- CycloneDX and SARIF outputs always follow their published schemas. Both are validated in CI.
- Releases are tagged from `main`, built by GoReleaser in GitHub Actions, and published with checksums and provenance attestations.
- The `v0` tag of the GitHub Action moves to the latest 0.x release.

## Changes to this document

Changes to governance follow the ADR process above.
