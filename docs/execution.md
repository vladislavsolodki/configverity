# Trusted local execution and replay

The Linux adapter accepts a separate `trustedRunner` document supplied explicitly with `--runner`. It contains a caller-controlled context identity, absolute executable path, explicit argument list, optional trusted working directory and temporary root, environment forwarding names, and artifact, variable, and file resolution maps. Use `variableTargets` and `fileTargets` to authorize each destination and its permitted reference IDs independently.

The driver owns application startup, fixture reset, test execution, and service teardown. ConfigVerity starts a dedicated process group, observes exit through a Linux process descriptor before reaping the leader, provides fresh private attempt directories, discards bounded process output, and validates evidence before persistence. Local execution requires Linux process-descriptor support. Keep executable and file paths in caller-controlled directories. [Containment limits](threat-model.md#trust-boundaries)

The driver reads `CONFIGVERITY_ARTIFACT`, `CONFIGVERITY_EXPERIMENT`, `CONFIGVERITY_ATTEMPT`, and `CONFIGVERITY_FILES`. It can publish structured behavior, JUnit XML, and snapshots to `CONFIGVERITY_RESULT`, `CONFIGVERITY_JUNIT`, and `CONFIGVERITY_SNAPSHOT`. Structured behavior echoes experiment and attempt IDs. Only allowed variables and resolved experiment inputs enter the child environment. The driver receives no unrelated inherited environment by default.

## Experiments and resumability

`matrix run CONTRACT PLAN --runner RUNNER --results DIRECTORY` executes the planned cells and writes validated per-attempt documents. Use `--resume --reuse-max-age DURATION` to reuse completed compatible attempts within a freshness window. The caller must choose a new context identity when relevant execution settings change. Matrix runs apply per-attempt and overall deadlines and record independent repetitions in separate result slots. An interrupted attempt cannot be reused as a completed result.

`isolate CONTRACT REQUEST --runner RUNNER` accepts a baseline, one artifact, a required assertion or rule, a budget, and ordered atomic change groups. Declare variable additions, changes and removals, prepared overlay additions, or file replacements. Earlier declared dependencies must be included in an admissible subset. Use `--progress DIRECTORY` to persist stable classified probes and explicitly resume with `--resume --reuse-max-age`. Private resolved inputs do not enter checkpoint documents.

Isolation reports `verified_1_minimal`, `confirmed_reduced`, `confirmed_original`, `inconclusive`, or `execution_error`. A 1-minimal result checks every admissible single-group removal against the same target. An inconclusive admissible removal cannot establish minimality. The guarantee applies to one-group removals from the retained set. The three confirmed isolation outcomes exit 0.

## Bundles and replay

`bundle create CONTRACT REQUEST ISOLATION-REPORT DIRECTORY` writes the public contract and experiment recipe, retained change IDs, probe evidence, and a manifest of file digests. Keep sensitive input values out of the contract and use the runner's trusted reference mapping for them. The bundle format carries no runner. The manifest records the file digests used by `bundle validate` and replay. Authenticity depends on who produced and transported the bundle.

`replay BUNDLE --runner RUNNER` resolves the same explicit experiment inputs in the caller's trusted environment. Use `--artifact ID --release RELEASE` for controlled artifact substitution. Replay outcome `reproduced` exits 0. Conclusive non-reproduction or a different failure exits 1. Inconclusive or execution errors exit 2. A non-reproduced regression applies to the tested conditions.
