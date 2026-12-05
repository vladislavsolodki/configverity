# Routing and benchmark fixtures

The routing application supplies previous and candidate Spring Boot artifacts for independently testing the packaged CLI. The capture probe supplies synthetic runtime evidence for the matched workflow comparison.

Use Java 25 and Maven with strict checksums. Set `maven_cache` to a new private absolute Maven cache. From the repository root, build both releases and the capture probe.

```sh
fixture=integration-tests/feasibility
mvn -C -B -q -f "$fixture/application/pom.xml" -Dmaven.repo.local="$maven_cache" -Dfixture.release=previous verify
mvn -C -B -q -f "$fixture/application/pom.xml" -Dmaven.repo.local="$maven_cache" -Dfixture.release=candidate verify
mvn -C -B -q -f "$fixture/collector/pom.xml" -Dmaven.repo.local="$maven_cache" package
```

The routing JARs are `application/target/routing-previous.jar` and `application/target/routing-candidate.jar` under this directory. The capture probe is the collector fixture's JAR under `collector/target`. The matched workflows launch the routing JARs on loopback using ordinary startup and capture evidence only for selected synthetic observations. Keep trial inputs, traces, and bundles in fresh private directories. [Benchmark commands and scope](../../docs/benchmark.md) · [Consumer verification](../../docs/release.md#local-verification)
