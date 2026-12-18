---
title: "Stop adding quantum-vulnerable code: a CI ratchet that teams accept"
description: "How to put post-quantum checks into CI without a wall of red builds: baselines for existing debt, a ratchet for new code, justified suppressions, SARIF in code review, CBOM diffs, and the crypto-agility habits that make the next migration cheaper."
date: 2026-12-17
order: 9
tags: ["CI/CD", "GitHub Actions", "SARIF", "Crypto-agility"]
image:
  src: /blog/gate-quantum-vulnerable-code-in-ci.jpg
  alt: "A row of semaphore railway signals on a gantry above the tracks at Knaresborough station."
  credit: "Mtaylor848"
  license: "CC BY-SA 4.0"
  licenseUrl: "https://creativecommons.org/licenses/by-sa/4.0/"
  source: "https://commons.wikimedia.org/wiki/File:Semaphore_signal_gantry,_Knaresborough_railway_station_(24th_August_2019).jpg"
---

An inventory tells you how much quantum-vulnerable cryptography you have today. It does not stop the number from growing tomorrow. While one team spends a quarter replacing RSA in a payment service, three other teams can add new ECDSA signing code, a new nginx configuration with a pinned classical curve list, and a dependency without post-quantum support.

The fix is a familiar one from linting, test coverage and security scanning: **a ratchet**. Existing debt is recorded and tolerated, new debt fails the build, and the record shrinks as the migration proceeds.

## Why "fail on everything" fails

The obvious first attempt is to run a scanner in CI with a severity threshold. On any real codebase, the first run finds hundreds of findings, the build goes red for reasons no pull-request author caused, and within a week someone sets the threshold to `none` or removes the job. Nothing has improved, and the team now associates the topic with noise.

A gate that people accept has three properties:

1. **It only blames the change in front of it.** A pull request fails for code it adds, not for code from 2017.
2. **It explains itself.** The failure says what was found, why it matters and what to use instead.
3. **It has a legitimate way out.** Some classical cryptography is correct on purpose. There must be a reviewed, visible way to say so.

## Step 1: record the existing debt

```bash
shorbreak baseline . -o .shorbreak/baseline.json
git add .shorbreak/baseline.json
```

A baseline is a list of finding fingerprints. Each fingerprint is built from the rule, the file, the matched code and the algorithm, **not the line number**. Moving code or adding lines above it does not bring old findings back. Changing the vulnerable line itself does, which is what you want: if you touch it, you own it.

Commit the baseline and review it like code. It is the official record of what the organization has agreed to migrate later.

## Step 2: fail only on what is new

```bash
shorbreak scan . --baseline .shorbreak/baseline.json --fail-on medium
```

Here is what that looks like on Shorbreak's example service after recording a baseline and adding one new ECDSA signing function:

```text
 Findings  CRITICAL 0  HIGH 0  MEDIUM 2  LOW 0   21 assets inventoried · 19 baselined · 0 suppressed

 SEVERITY  RISK  LOCATION          FINDING
 MEDIUM    P2    api/crypto.py:32  EC P-256 key generation PQS002
                 → Use ML-KEM (FIPS 203) for key establishment or ML-DSA (FIPS 204) for signat…
 MEDIUM    P2    api/crypto.py:33  ECDSA signature PQS002
                 → Plan migration to ML-DSA-65 (FIPS 204).

shorbreak: findings at or above medium (fail-on)
```

The 19 known findings stay in the inventory, marked as baselined, and do not affect the exit code. The two new ones fail the job with exit code 1, each with a concrete replacement.

To make every run use the baseline, set it once in `shorbreak.yaml`:

```yaml
baseline: .shorbreak/baseline.json
```

## Step 3: put it where reviewers look

On GitHub, the Shorbreak action runs the scan, uploads SARIF to code scanning, keeps the CBOM and an HTML report as a build artifact, and writes a summary to the job page:

```yaml
name: shorbreak
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # needed to upload SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: alissonpelizaro/shorbreak@v0
        with:
          baseline: .shorbreak/baseline.json
          fail-on: medium
```

With SARIF in code scanning, new findings show up as annotations on the pull request diff, on the exact line, grouped by category and with GitHub's severity levels. That is where the conversation should happen: in review, next to the code, with the remediation in view.

Outside GitHub, the pattern is the same: one binary and an exit code. GitLab can include the template that ships in the repository; Jenkins, Azure Pipelines and pre-commit need only a `go install` and one command. Exit code `0` means clean, `1` means findings at or above the threshold, and `2` means a usage or runtime error. Reports are written before the exit code is decided, so they are available even when the job fails.

## Step 4: allow justified exceptions, visibly

Some classical cryptography belongs where it is: a probe that must offer old groups to detect them, an integration with a partner appliance, verification of signatures made years ago. For those, write the reason next to the code:

```nginx
ssl_ecdh_curve prime256v1;  # shorbreak:ignore partner appliance, tracked in OPS-1234
```

```go
// shorbreak:ignore the probe offers classical groups on purpose, to detect fallback.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
```

Suppressed findings do not disappear. They are counted in the summary, kept in the JSON output and in the CBOM, and left out only of the table and of SARIF. An auditor can still list every exception and its reason. Shorbreak scans its own repository in CI this way.

A simple rule keeps the two mechanisms apart: **baseline what you intend to migrate; suppress what is correct as it is.**

## Step 5: measure the migration, not the activity

The baseline becomes the progress report. Regenerate it after each migration step and review the diff in the pull request: a baseline that shrinks is progress anyone can verify.

For a broader view, keep one CBOM per release and compare them:

```bash
shorbreak diff main.cdx.json pr.cdx.json --fail-on-new
```

`--fail-on-new` fails when a change adds quantum-vulnerable or broken assets, or more occurrences of existing ones. The action also exposes a `readiness` output, the percentage of public-key assets that are already quantum-safe or hybrid, which you can send to a dashboard. Readiness over time is the simplest honest metric a migration has. The [CBOM article](/shorbreak/blog/cbom-cyclonedx-cryptographic-inventory/) shows a diff in detail.

## A rollout plan that works

1. **Week 1: observe.** Run the scan with `fail-on: none` on the main branch. Read the results with the teams that own the code. Fix obvious false positives in configuration, exclude vendored code and test fixtures that do not ship.
2. **Week 2: baseline.** Commit the baseline. Enable SARIF upload so findings appear in code scanning.
3. **Week 3: ratchet.** Turn on `fail-on: high` with the baseline. New quantum-vulnerable key exchange now fails pull requests.
4. **Next quarter: tighten.** Move to `fail-on: medium` to cover new signatures and certificates. Add the CBOM diff gate. Make the scan a required check in branch rules.
5. **Ongoing: burn down.** Plan migration work from the prioritized findings (`P1` first), shrink the baseline, and report readiness.

## Crypto-agility: making this the last painful migration

A gate stops the problem from growing. Crypto-agility makes the next change cheaper. The same habits pay off for post-quantum algorithms and for whatever comes after them:

- **Centralize cryptography.** Call one internal module for "sign", "verify", "encrypt" and "agree a key", instead of using primitives directly across the code base. A migration then changes one module, not two hundred call sites.
- **Choose algorithms in configuration, not in code**, and keep the list in one place per service.
- **Record the algorithm with the data.** Tokens, encrypted blobs and signatures should carry an algorithm identifier, so old and new can coexist during a transition.
- **Automate keys and certificates.** Rotation that runs every few weeks makes an algorithm change a configuration change.
- **Test with more than one algorithm.** A test suite that runs against both a classical and a post-quantum configuration catches hard-coded assumptions about key and signature sizes early.
- **Keep the inventory in the pipeline.** The CBOM from every build is the input for the next migration, whatever it is.

None of this needs to wait for a migration budget. A baseline and a single CI job take an afternoon to set up, and they stop the problem from getting worse while the real work is planned.

*Further reading in the manual: [GitHub Actions](/shorbreak/docs/guides/github-actions/), [Baselines and suppressions](/shorbreak/docs/guides/baselines/), [GitLab and other CI](/shorbreak/docs/guides/other-ci/).*
