# Release maintenance

The CLI and collector build as version 1.0.0. The stable tag is `v1.0.0`. Build publication artifacts from the same clean source revision named by the tag. Retain the revision, toolchain versions, test results, SBOM, and checksums.

## Local verification

Use the versions pinned by the workflows. Set `audit` to a private absolute directory and `java21` and `java25` to the corresponding JDK homes. Run from the source directory.

```sh
go mod verify
go vet ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run
go test -race -coverpkg=./internal/...,./cmd/... -coverprofile="$audit/unit.out" ./...
go test ./internal/protocol -run='^$' -fuzz=FuzzStrictJSON -fuzztime=15s
go run ./scripts/schema > "$audit/schema.json"
cmp schemas/v1.json "$audit/schema.json"
python3 scripts/package_cli.py --output "$audit/cli"
```

The archive command requires a clean revision for stable packaging. Add `--local-candidate` to build a working-tree candidate with dirty metadata. Compare the packaged CLI help, schema, Java `javap -public -s` descriptors, and canonical vectors with the previous compatibility evidence. [Public compatibility](compatibility.md)

```sh
for boot in 3.5.16 4.2.0; do
  for runtime in "$java21" "$java25"; do
    (cd collectors/spring-boot && JAVA_HOME="$runtime" ./gradlew --no-daemon \
      --dependency-verification strict -PspringBootVersion="$boot" \
      -PruntimeJavaHome="$runtime" spotlessCheck test jacocoTestCoverageVerification javadoc)
  done
done
```

`-PruntimeJavaHome` explicitly selects the test JVM. Prepare the routing fixture JARs with Maven strict checksums. Stage the collector locally. Run `scripts/verify_consumers.py --help` and execute all 58 cases on each JDK with the extracted CLI and isolated caches. Run the Git fixture with `integration-tests/onboarding/verify.py` and the Linux quick start with the packaged CLI. Collect an instrumented consumer profile with `GOCOVERDIR` and merge it with the unit profile using `scripts/check_coverage.py`. Require 90% Go statement and 90% Java line and branch coverage. [Fixture preparation](../integration-tests/feasibility/README.md) · [Local staging](install.md#optional-spring-boot-collector)

Run SonarQube with `SONAR_HOST_URL` and `SONAR_TOKEN` set externally. Supply the matching Go and JaCoCo profiles, compiled Java classes, and resolved Java libraries. Require a passing gate, at least 90% overall and new-code coverage, at most 3% duplication and zero unresolved issues or security hotspots.

Rebuild the Linux CLI archive and collector binaries, sources and Javadoc independently with separate caches and compare them byte for byte. Run `scripts/verify_native_archive.py` on each target. Inspect the package's `LICENSE`, consolidated `THIRD_PARTY_NOTICES.md`, and version metadata. Verify the Java JARs retain `META-INF/LICENSE` and that the Javadoc JAR retains `legal/`. [Third-party notices](../THIRD_PARTY_NOTICES.md)

## Supply-chain security

Inventory the actual CLI and collector distributions separately from build, verification, and benchmark tools. Run `scripts/distribution_sbom.py` with the extracted CLI, staged collector directory, and Maven JSON dependency tree for a consumer declaring just the collector. Use the same Go version as the binary so its standard-library vendor inventory matches. Scan the distribution SBOM with OSV-Scanner and the Go source and binary with `govulncheck`. Retain advisories, inventory coverage, and applicable notices. The DejaVu font in the Javadoc archive has license evidence and no applicable OSV ecosystem coverage. Application-provided Spring dependencies belong to the consumer's inventory.

Go's vendor inventory includes the DNS message package from `golang.org/x/net`. Module-level advisories also cover packages absent from the executables. Retain the raw results and check package and symbol applicability for each target. For `GO-2026-5942`, the tested Go 1.27.4 binaries contain the DNS package but none of the advisory's affected symbols. The Go standard-library release is outside the advisory's affected range. Recheck this disposition after any toolchain or link-graph change. [Go advisory](https://pkg.go.dev/vuln/GO-2026-5942)

Plexus Utils 3.5.1 and 3.6.0 are used by Maven plugins in fixture build and verification workflows. ConfigVerity distributes neither version. The affected archive extraction class was absent from sampled executions on controlled inputs. Before release, obtain a supported tooling fix or record the maintainer's explicit disposition of the residual build and CI risk. [Plexus advisory](https://github.com/advisories/GHSA-6fmv-xxpf-w3cw)

Embedded Kotlin/IntelliJ build-tool content still has incomplete byte-level identification and module-level attribution. The upstream license and source-coordinate scan cover the identified source lineage. Keep embedded provenance and attribution limitations in release evidence. [Upstream source license](https://github.com/JetBrains/intellij-community/blob/idea/251.27812.49/LICENSE.txt)

## Hosted verification and publication

1. Run the pinned workflows from the clean release revision. Retain native Linux amd64, Windows amd64 and macOS arm64 results, artifact checksums, and the Linux trusted-run evidence. Retain the separate distribution and tooling inventories alongside hosted security output. [Verification workflow](../.github/workflows/verify.yml) · [Security workflow](../.github/workflows/security.yml)
2. Close or explicitly disposition the relevant upstream build risks and review embedded attribution. Build the final packages from the clean revision. Verify `configverity-1.0.0-linux-amd64.tar.gz`, `configverity-1.0.0-windows-amd64.zip`, and `configverity-1.0.0-darwin-arm64.tar.gz` on the corresponding platforms. Check collector POM and Gradle module coordinates, the JARs and legal files, and the final SBOM and checksums.
3. Create `v1.0.0` on that revision. Sign the checksum manifest and Maven publication files. Submit the staged Maven layout for `io.github.vladislavsolodki:configverity-spring-boot:1.0.0` through the Central Publisher Portal using the release namespace. Keep keys and publisher credentials in the release environment. [Central Portal publication](https://central.sonatype.org/publish/publish-portal-upload/)
4. Publish the verified CLI archives, signed checksum manifest, SBOM and release notes on GitHub Releases. Reinstall both public distributions and verify their identity and basic workflows.

For configuring consumer jobs, see the [independent CI example](authoring.md#run-in-consumer-ci).
