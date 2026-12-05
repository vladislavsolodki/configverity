# ConfigVerity

**Catch configuration regressions before deployment.** ConfigVerity tests how applications behave across configuration changes, upgrades, and rollbacks. When a named failure occurs, it can isolate the configuration changes that reproduce it and save a regression bundle for another run.

Run an application and its existing tests through a separate driver. The source of the application can stay as it is. Configuration files describe intent. Defaults, precedence, conversion, and startup code determine the settings the application actually uses. ConfigVerity can check those settings alongside observed behavior.

## Run the Linux quick start

Use the Go version in `go.mod` and Python 3.12. Clone or unpack the source and run the following from the repository root with a fresh output directory. [Installation](docs/install.md)

```sh
go build -trimpath -o configverity ./cmd/configverity
python3 examples/black-box/quickstart.py --cli ./configverity --output checkout-results
```

```text
Baseline passes. Candidate violates checkout-approved. Route and policy reproduce the failure together.
```

The example writes a contract, a separate trusted runner definition, and the resulting evidence. It checks the baseline and changed inputs, removes a logging change that is unnecessary to reproduce the failure, and replays the bundle. To adapt this workflow, start with `configverity init` and point the generated runner at your application and test. [Author a workflow](docs/authoring.md)

## Verify what matters to the release

| Mode | Evidence |
| --- | --- |
| `behavior-only` | Existing application assertions from structured results, JUnit XML, startup reporting, or declared exit status. |
| `configuration-only` | Selected effective configuration observations and rules from compatible snapshots. |
| `combined` | Both application assertions and the configuration evidence declared by the contract. |

A compatibility matrix checks combinations of application artifacts and deployment inputs. Declare upgrade, bridge rollout, and rollback paths to see which steps pass, fail, or lack evidence. The optional Spring Boot collector adds selected Environment, Binder, and existing application-object observations. [Release diagnosis](docs/diagnose.md) · [Spring Boot capture](docs/spring-boot.md)

## Isolate and replay

Isolation reruns a selected failure against subsets of declared changes within an experiment budget. With verified 1-minimality, the retained set still reproduces the failure and every admissible removal of one retained group conclusively stops it. Smaller failing sets may exist elsewhere. A bundle records the recipe and digests. Replay requires a separately authorized local runner, which resolves protected inputs by reference. [Trusted execution and replay](docs/execution.md)

Linux amd64 is verified for both offline analysis and trusted application execution. Windows amd64 and macOS arm64 cross-compile and await native offline verification. Trusted application execution requires Linux with process-descriptor support. [Compatibility and CLI reference](docs/compatibility.md)

[Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache License 2.0](LICENSE)
