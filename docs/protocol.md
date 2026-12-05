# Version 1 protocol

The [JSON schema](../schemas/v1.json) describes document structure. Runtime validation checks identity, supported observations and predicates, cross-document references, and typed semantics. Contracts and trusted runner files also accept YAML with a single document and JSON-compatible scalar values. All other documents require JSON. Quote strings that resemble numbers or Booleans. Aliases, anchors, custom tags, duplicate keys, unknown fields, and malformed Unicode are rejected.

The limits are 1 MiB per JSON document, 32 levels of nesting, 4,096 items in a collection, and 16 KiB per string. Values may be unavailable even when the document is valid.

## Identity and normalization

`schemaVersion` is the integer 1. `kind` names the document. Application, release, environment, instance, observation, assertion, and rule identifiers use a limited ASCII alphabet. Select observation bindings explicitly per release. The `*` binding applies when the release has no specific binding.

Identity hashes use SHA-256 over canonical JSON with object names sorted by UTF-16 code units, minimal JSON string escaping, and integral structural numbers within the interoperable safe-integer range. Typed numeric values appear as strings. Lists retain their order.

Integer and decimal strings retain exact precision. Use nanoseconds through days for simple duration values, including `1000ms` and `1s`. Data sizes use bytes or binary multipliers written as `KB`, `MB`, `GB`, `TB` or their IEC equivalents. Booleans and activation states use JSON booleans. Presence is a declared state. Missing, null, invalid, unavailable, protected, and present observations remain distinguishable. A comparison involving two protected values provides no value-equality evidence.

Experiment plans, capture plans, verification policy, and execution context have distinct identities. Trusted variable and file references are opaque identifiers. Resolve their content in the trusted execution scope. Digest checks validate public document consistency and optionally content integrity of caller-selected artifacts.

## Validation and reports

`configverity validate` accepts the `contract`, `capturePlan`, `snapshot`, and `behavioralResult` kinds. Commands that consume other document kinds validate them in context. `import actuator` accepts an existing `env` or `configprops` response, the capture plan, separate authorization, and a caller-supplied capture timestamp. It performs no network request.

Use `--format json` where available for structured verification reports. Output files use exclusive creation. A confirmed violation survives incomplete evidence elsewhere in the same report. [CLI syntax and exit codes](compatibility.md#command-exit-codes)

## Contracts and gates

Every contract declares exactly one `mode`. `behavior-only` requires an assertion marked as required and rejects configuration observations and rules. `configuration-only` requires a required observation or permanent rule and rejects behavioral assertions. `combined` requires both classes of evidence. The plan's policy digest binds the declared mode, rules and assertions. A result from a different plan cannot satisfy the new mode.

An imported Actuator snapshot carries the identity of its authorized capture plan. Configuration-only and combined contracts may use the same capture plan when their observation projections match. Required behavior and matrix attempt association are checked separately. An isolation report carries the canonical `experiment` digest of the complete contract and isolation request. Bundle validation checks that identity before accepting the report. [Trusted execution and replay](execution.md)

Declare logical observations by kind, type, export policy, and requiredness. Permanent operators are `present`, `absent`, `eq`, `in`, `min`, `max`, `sourceIn`, `sameAs`, `lessOrEqual`, `greaterOrEqual`, `activeProfile`, and `forbidProfile`. Rules can name an environment or instance. Explicit value authorization is required for value-dependent rules.

Map required assertions to structured outcomes, JUnit case identities, startup reports, or explicit exit expectations. A JUnit mapping uses `classname#name` and can vary by artifact release. The class name cannot contain `#`. Case evidence comes from unqualified `testcase` elements inside the suite tree. Documents with qualified elements or text outside the root are rejected. Only the selected outcome is exported. Required skipped, errored, missing, or inconclusive evidence cannot establish a pass.

Use exact artifact and input combinations in deployment paths. An attribution grid defines the four controlled comparisons. Repeated evidence must agree under the declared execution context. Attribution classifies where effects appear across the two input and two release dimensions. Sensitivity checks can assert a typed value, changed or unchanged observation, activation change, or continuing behavioral and permanent policy satisfaction.

A gate policy binds an application, environment, previous release, and candidate release. Use exact state, value, or source transitions with previous and candidate values, a reason, optional expiry, and required or permitted semantics. Select required compatibility cells, deployment paths, or both, and provide their plan and result files with `--plan` and repeated `--result`. The gate checks the recording time of compatibility results and the capture time of each attached snapshot against the policy freshness window. A fresh result cannot make an older snapshot eligible. Additional snapshots supplied with `--instance` must have unique compatible instance identities. Use trusted CI policy and baseline storage. Candidate snapshots never promote themselves.

### Gate inputs by mode

Use the behavior-only [release-policy example](authoring.md#evaluate-a-release-policy) for a gate with results and no snapshots. A configuration-only policy with no required matrix cells or paths can run directly against two compatible independent snapshots. The following examples use the release identities and freshness requirements of their policies. Set `gate_at` to an RFC 3339 evaluation time, as in the authoring example.

```sh
configverity gate configuration.yml configuration-policy.json approved.json candidate.json \
  --at "$gate_at" --format json
```

A combined gate also supplies the plan and all required results. The attempt results carry any configuration evidence required by their cells. The independent snapshots serve the release transition and fleet checks.

```sh
configverity gate combined.yml combined-policy.json approved.json candidate.json \
  --plan plan.json --result attempts/previous.baseline.001.json \
  --result attempts/candidate.baseline.001.json --at "$gate_at" --format json
```
