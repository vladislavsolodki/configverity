# Author a ConfigVerity workflow

## Verify a minimal behavior matrix

Use Linux and an [installed CLI](install.md). Create the following two files in a private working directory. `/bin/true` is a smoke-test driver that exercises the interface. Use the [checkout quick start](../README.md#run-the-linux-quick-start) to see a regression in an application.

Save this application contract as `configverity.yml`. It defines one required exit-status assertion and two artifacts using the same baseline input.

```yaml
kind: contract
schemaVersion: 1
application: example
environment: test
mode: behavior-only
assertions:
  - id: existing-test
    source: exit
    required: true
    exit: 0
matrix:
  artifacts:
    - id: previous
    - id: candidate
  inputs:
    - id: baseline
  budget:
    attempts: 1
    maxExperiments: 2
    timeoutMillis: 10000
    totalMillis: 20000
```

Save the separate trusted runner as `runner.yml`. It authorizes the executable and maps artifact identifiers to local paths.

```yaml
kind: trustedRunner
schemaVersion: 1
context: local-test
executable: /bin/true
arguments: []
artifacts:
  previous: /bin/true
  candidate: /bin/true
```

Run the following with fresh `plan.json` and `attempts` paths. Matrix verification returns exit 0 and reports `pass` for both cells.

```sh
configverity validate configverity.yml
configverity matrix plan configverity.yml -o plan.json
configverity matrix run configverity.yml plan.json --runner runner.yml --results attempts
configverity matrix verify configverity.yml plan.json attempts/*.json --format json
```

For an existing application, set the runner executable to the absolute path of your test driver and supply its arguments. The driver receives the selected packaged artifact as `CONFIGVERITY_ARTIFACT`. Use `configverity init` to generate single-artifact starter files in a fresh directory. Set each artifact's `release` when its release name differs from `id`. A plan uses cell names of the form `artifact.input`. [Driver responsibilities](execution.md)

## Evaluate a release policy

Save this separate policy as `release-policy.json`. It requires fresh results for the previous and candidate cells. Run the gate within one minute of the matrix run, or regenerate the attempts in a fresh directory. Standalone `gate` takes an explicit RFC 3339 clock. This example uses Python 3 to supply the current UTC time.

```json
{
  "kind": "gatePolicy",
  "schemaVersion": 1,
  "application": "example",
  "environment": "test",
  "previous": "previous",
  "candidate": "candidate",
  "maxAgeMillis": 60000,
  "cells": ["previous.baseline", "candidate.baseline"]
}
```

```sh
gate_at=$(python3 -c 'from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat())')
configverity gate configverity.yml release-policy.json --plan plan.json \
  --result attempts/previous.baseline.001.json \
  --result attempts/candidate.baseline.001.json --at "$gate_at" --format json
```

The gate returns exit 0 with outcome `pass`. To run and verify a fresh matrix in one command, use `configverity diagnose --contract configverity.yml --runner runner.yml --policy release-policy.json`. [Diagnosis and exit codes](diagnose.md)

For more complex deployments, add input sets and declare ordered compatibility paths in the matrix. The policy can require named cells, named paths, or both. Keep approved policies independent of candidate-controlled input. [Contracts and gates](protocol.md#contracts-and-gates)

## Choose the evidence required

| Mode | Contract evidence | Release evidence |
| --- | --- | --- |
| `behavior-only` | At least one required application assertion. | A separate policy and matching, fresh results for the required cells or paths. |
| `configuration-only` | A required observation or permanent configuration rule. | A separate policy, an approved baseline snapshot, a candidate snapshot, and any required matrix or fleet evidence. |
| `combined` | Both kinds of evidence. | Configuration evidence and experiment results. A separate candidate snapshot cannot replace a required per-attempt snapshot. |

Use logical IDs to select observations and physical bindings to read them in each release. Keep private values out of the contract and policy. Resolve protected environment and file references through a separately trusted runner. A matrix snapshot carries a digest binding it to one attempt. Producer authenticity depends on your artifact and evidence transport. [Spring Boot capture](spring-boot.md) · [Protocol](protocol.md)

## Run in consumer CI

Use your application's build and existing tests. Provision the CLI separately from the consumer source, either from an approved local build or from a verified release after publication. The following job assumes a trusted Linux runner already has the approved executable, and that your repository supplies `./mvnw`, the contract, release policy, and a runner definition that points to your test driver and packaged artifacts.

```yaml
name: Configuration checks
on: workflow_dispatch
permissions:
  contents: read
jobs:
  verify:
    if: github.ref_protected
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
      - run: ./mvnw -B package
      - run: |
          printf '%s  %s\n' "$CLI_SHA256" "$CLI_PATH" | sha256sum -c -
          "$CLI_PATH" diagnose --contract configverity.yml --runner ci/runner.json \
            --policy ci/release-policy.json --format json
        env:
          CLI_PATH: ${{ vars.CONFIGVERITY_CLI_PATH }}
          CLI_SHA256: ${{ vars.CONFIGVERITY_CLI_SHA256 }}
          APP_TEST_REFERENCE: ${{ secrets.APP_TEST_REFERENCE }}
```

Set the executable path and SHA-256 from the approved installation. Map `APP_TEST_REFERENCE` in the runner only if the workflow needs that input. Review the selected ref, runner, and driver before exposing protected inputs. For a configuration-only or combined job, supply approved snapshots as described in the diagnosis guide. [Diagnosis](diagnose.md) · [Trust model](threat-model.md)
