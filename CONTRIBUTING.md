# Contributing to ConfigVerity

Use a GitHub issue to report a bug or propose a change. Describe the affected workflow, the expected behavior, and a reproduction with synthetic input. For changes to the protocol, public API, or supported workflows, discuss the design with maintainers before starting a large implementation. Report vulnerabilities privately. [Security policy](SECURITY.md) · [Compatibility reference](docs/compatibility.md)

Use the Go version in `go.mod` and the checked Gradle wrapper. Run `go test -race ./...` and `go vet ./...` for Go changes. For collector changes, run `./gradlew --no-daemon --dependency-verification strict test javadoc` from `collectors/spring-boot` with a supported JDK. Run the relevant consumer, schema, and compatibility checks when a change crosses those boundaries. [Verification commands](docs/release.md#local-verification)

Update public guidance, Javadoc, and Go documentation where contracts change. Document security-sensitive constraints and preserve evidence identity, verification modes, and command exits. Use focused tests that demonstrate the expected result and the failure it prevents. Keep generated output, local evidence, private runner definitions, and credentials out of commits.
