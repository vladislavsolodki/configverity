# Compatibility and CLI reference

This reference describes the ConfigVerity 1.0.0 command line, Java API, and evidence formats.

| Surface | Compatibility |
| --- | --- |
| CLI | `init`, `validate`, `prepare`, `verify`, `compare`, `explain`, `matrix plan`, `matrix run`, `matrix verify`, `gate`, `diagnose`, `isolate`, `bundle`, `replay`, `import`, and `version`. Use the packaged command help as the flag baseline. |
| Evidence modes | Required `behavior-only`, `configuration-only`, or `combined`. Missing, unknown, and duplicate mode declarations fail. Configuration commands report configuration-only scope. A combined release requires both kinds of evidence. |
| Exit statuses | 0 for the requested successful operation, 1 for confirmed violation, 2 for incomplete or invalid evidence or an execution error. `diagnose` preserves release, matrix, isolation and replay outcomes separately. Its exit 0 requires a passing release gate. |
| Structured documents | Strict version-1 JSON. Contracts and trusted runners also accept the bounded YAML subset. Generated plan, capture and execution identifiers follow the versioned schema. Definition changes require compatibility review for readers, writers and canonical digests. |
| Trusted runner | Explicit local file authorization and allowlisted environment and file references. Application execution on Linux uses the per-attempt protocol and temporary work directory. The trusted-adapter boundary remains in effect wherever experiment results are accepted. |
| Spring collector | Optional Java 21 bytecode. Spring Boot 3.5.16 and 4.2.0 on Java 21 and 25. Public activation and capture guidance, supported observation kinds, and redaction rules are part of the baseline. |
| Evidence identity | The matrix policy digest binds the mode, rules and assertions. Matrix results match the plan, cell, artifact, input, context and unique attempt. Every attached matrix snapshot carries an attempt association. Independent gate snapshots retain separate release, capture and instance identity. |
| Isolation and replay | Deterministic bounded execution over declared admissible changes. 1-minimality requires every admissible single-group removal to finish and be evaluated. Replay compares the same target under a trusted runner and preserves distinct failure and non-reproduction outcomes. |
| Reports and bundles | Versioned JSON, human-readable terminal and Markdown output where the command supports them, and a digest manifest for protected bundles. The isolation report's `experiment` digest binds it to the full contract and isolation request. |

[Protocol](protocol.md) · [Authoring](authoring.md) · [Collector](spring-boot.md) · [Bundle and replay](execution.md)

## Command exit codes

| Commands | Exit 0 | Exit 1 | Exit 2 |
| --- | --- | --- | --- |
| `init`, `validate`, `prepare`, `explain`, `matrix plan`, `matrix run`, `bundle create`, `bundle validate`, `import actuator`, `help`, `version` | Requested operation completed | — | Invalid input, evidence, invocation or execution failure |
| `verify`, `compare`, `matrix verify`, `gate` | Passing verification | Confirmed violation, including reports with additional incomplete checks | Insufficient or invalid evidence or execution failure |
| `diagnose` | Passing release gate with successful requested phases | Confirmed failure in the reported decision | Incomplete, invalid or failed execution, including a passing matrix without a release policy |
| `isolate` | Completed isolation with a conclusive outcome | — | Inconclusive or execution error |
| `replay` | Selected failure reproduced | Selected failure did not reproduce or a different failure occurred | Inconclusive or execution error |

## CLI syntax and flags

These entries describe the 1.0.0 command line. Every command accepts `-h` or `--help`. `-o` aliases `--output`, which defaults to `-` for standard output. `--format` accepts `terminal`, `json`, and `markdown` and defaults to `terminal`. `--instance` and `--result` accept repeated values.

| Command and operands | Other flags |
| --- | --- |
| `init` | None |
| `validate DOCUMENT` | `--kind` (default `contract`) |
| `prepare CONTRACT RELEASE` | `--output` |
| `explain CONTRACT SNAPSHOT OBSERVATION` | `--output` |
| `verify CONTRACT SNAPSHOT` | `--format`, `--output` |
| `compare CONTRACT PREVIOUS CANDIDATE` | `--format`, `--output` |
| `matrix plan CONTRACT` | `--output` |
| `matrix run CONTRACT PLAN` | `--runner`, `--results`, `--resume`, `--reuse-max-age` |
| `matrix verify CONTRACT PLAN [RESULT...]` | `--format`, `--output` |
| `isolate CONTRACT REQUEST` | `--runner`, `--progress`, `--resume`, `--reuse-max-age`, `--output` |
| `bundle create CONTRACT REQUEST ISOLATION-REPORT DIRECTORY` | None |
| `bundle validate DIRECTORY` | None |
| `replay BUNDLE` | `--runner`, `--artifact`, `--release`, `--artifact-digest`, `--output` |
| `gate CONTRACT POLICY [BASELINE CANDIDATE]` | `--at` (required), `--instance`, `--plan`, `--result`, `--format`, `--output` |
| `diagnose [CONTRACT]` | `--contract`, `--runner`, `--work`, `--resume`, `--reuse-max-age`, `--policy`, `--baseline`, `--candidate`, `--instance`, `--at`, `--cell`, `--from-input`, `--target`, `--request`, `--isolate`, `--replay`, `--format`, `--output` |
| `import actuator CAPTURE-PLAN AUTHORIZATION DIAGNOSTIC` | `--captured-at`, `--endpoint` (default `env`), `--output` |
| `help [command]`, `version` | None |

## Java public API

The Maven coordinate is `io.github.vladislavsolodki:configverity-spring-boot:1.0.0`. The public types live in `io.github.vladislavsolodki.configverity`.

| Type | Public signatures |
| --- | --- |
| `ConfigVerity` | `static void capture(ConfigurableApplicationContext, Path, Path, Path, Map<String, Supplier<?>>, Clock) throws IOException` |
| `StartupCapture` | Public no-argument constructor and `void onApplicationEvent(ApplicationReadyEvent)`. The compiled class includes the `onApplicationEvent(ApplicationEvent)` bridge required by `ApplicationListener<ApplicationReadyEvent>`. |

The bytecode targets Java 21. Local verification covers Java 21 and 25 with Spring Boot 3.5.16 and 4.2.0. The optional collector is independent of the offline CLI. [Collector activation and capture](spring-boot.md)

## Protocol and platform boundaries

The version 1 JSON schema describes the public documents. Unsupported schema versions are rejected. Canonical digests use sorted keys and UTF-8 JSON with interoperable value representations. Matrix result association binds the selected evidence, plan, input, and attempt. It provides consistency under the trusted producer model. The replay bundle contains `contract.json`, `experiment.json`, `isolation.json`, and `manifest.json`. Bundle hashes and the isolation report identity cover those inputs. Replay reports the requested target and whether it reproduced, failed differently, failed to reproduce, or was inconclusive. The runner is a separately authorized local file. Isolation checks declared admissible changes and classifies incomplete evidence explicitly. [Schema](../schemas/v1.json) [Canonical values and reports](protocol.md) [Runner, isolation and replay](execution.md)

Linux amd64 is verified for offline analysis and trusted execution. Trusted execution requires Linux with process-descriptor support. Windows amd64 and macOS arm64 cross-compile and await native offline verification.
