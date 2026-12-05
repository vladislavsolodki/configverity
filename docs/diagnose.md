# Diagnose a release candidate

`diagnose` runs the declared matrix using a separately trusted runner. A release policy adds the same evidence checks as `gate`. Isolation and replay are opt-in. The report keeps matrix, release gate, isolation, and replay outcomes separate. [Passing release-policy example](authoring.md#evaluate-a-release-policy)

## Reproduce the checkout regression

Run the [Linux quick start](../README.md#run-the-linux-quick-start) to generate `checkout-results/contract.json` and `checkout-results/runner.json`. With `configverity` on your `PATH`, provide the same synthetic inputs and execute the explicit selection below.

```sh
export DEMO_ROUTE_OLD=manual DEMO_ROUTE_NEW=automatic
export DEMO_POLICY_OLD=warn DEMO_POLICY_NEW=enforce
configverity diagnose --contract checkout-results/contract.json \
  --runner checkout-results/runner.json --work checkout-diagnosis \
  --cell checkout.candidate --from-input baseline \
  --target assertion:checkout-approved --replay --format json
```

This returns exit 1. The selected cell has a confirmed violation, isolation reports `verified_1_minimal`, and replay reports `reproduced`. No release policy was supplied, so no release gate was evaluated. Use a fresh `--work` path for later runs.

## Authorize diagnosis phases

- To use a selector declared in the contract's `diagnosis` object, pass `--isolate`. That object names `cell`, `fromInput`, and optionally `target`. The declaration alone never launches isolation.
- To select independent reference changes directly, pass `--cell` and `--from-input`, as above. These flags authorize isolation without `--isolate`. Use `--target assertion:ID` or `--target rule:ID` if the intended target is ambiguous. With complete cell evidence and a single eligible failure, the target can be inferred.
- For atomic groups, declared dependencies, or a separate budget, pass `--cell` and `--request` in place of `--from-input`. The request must materialize the selected cell input and match the artifact and confirmed failure. Derived environment removals must be explicitly unset in the candidate input.
- Add `--replay` to execute a confirmed bundle through the trusted runner. The flag requires one of the isolation selections above and launches no isolation by itself.

Derived isolation reuses the plan's repetition and timeout limits and caps the experiment limit at 1,000 probes. Isolation starts with fresh baseline evidence under the isolation identity. [Isolation and replay](execution.md)

## Supply release evidence

| Mode | Additional diagnosis flags for a release decision |
| --- | --- |
| `behavior-only` | `--policy POLICY` selects required behavioral cells or paths. |
| `configuration-only` | `--policy POLICY --baseline APPROVED --candidate CANDIDATE` plus any additional `--instance SNAPSHOT` evidence required by policy. |
| `combined` | The same policy and snapshot flags, with required behavior supplied by the declared matrix. |

Use `--at` with an RFC 3339 timestamp to evaluate policy at an explicit time. Otherwise the gate uses the evaluation clock. Keep independent gate snapshots distinct from per-attempt captures.

## Read and resume results

Exit 0 requires a passing matrix and release gate, with successful requested phases. Exit 1 reports a confirmed violation. Exit 2 reports unavailable, incomplete, or invalid evidence or execution failure. A passing matrix without a policy returns exit 2. A successful reproduction documents the failure and leaves a confirmed violation in the result. Inspect the `releaseGate` field for the policy decision itself. [Command exit codes](compatibility.md#command-exit-codes)

Use `--work` to choose a private working directory. When omitted, the CLI creates a new `.configverity-*` directory. Resume with `--work DIRECTORY --resume --reuse-max-age 5m` to reuse compatible fresh evidence. Set a new runner context when execution conditions or the values behind opaque references change. The JSON report summarizes observation states and provenance without their values. Keep authorized per-attempt value snapshots in private storage.
