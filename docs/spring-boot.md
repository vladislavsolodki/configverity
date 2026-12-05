# Spring Boot collector

The optional collector runs inside a Spring Boot application. It observes selected Environment properties, freshly converted Binder values, and values supplied from existing application objects. The Maven coordinate is `io.github.vladislavsolodki:configverity-spring-boot:1.0.0`. [Maven and Gradle configuration](install.md#optional-spring-boot-collector) · [Tested versions](compatibility.md#java-public-api)

## Capture and verify a runtime value

Use Java 21 or 25, Maven, an installed `configverity`, and the local Maven stage from the installation guide. Set `staging_uri` to the `file:` URL printed by the staging command. From the repository root, build the existing consumer fixture. It already declares the collector dependency.

```sh
mvn -C -B -f integration-tests/consumer-fixtures/spring/pom.xml \
  -DconfigverityRepository="$staging_uri" package
fixture_jar="$PWD/integration-tests/consumer-fixtures/spring/target/consumer-0.0.1-SNAPSHOT.jar"
```

Keep the absolute `fixture_jar` path, then switch to a private working directory for the remaining steps. Save the contract as `spring-contract.yml`. It selects the bound duration and requires the equivalent value of one second.

```yaml
kind: contract
schemaVersion: 1
application: demo
mode: configuration-only
environment: test
observations:
  - id: timeout
    kind: binder
    type: duration
    export: value
    required: true
    bindings:
      '*': demo.timeout
rules:
  - id: expected-timeout
    observation: timeout
    operator: eq
    value: 1s
```

Save the independently approved binding and instance as `spring-authorization.json`. Store authorization with the operator who controls evidence disclosure.

```json
{
  "kind": "captureAuthorization",
  "schemaVersion": 1,
  "application": "demo",
  "release": "candidate",
  "environment": "test",
  "instance": "demo-1",
  "profiles": ["default"],
  "observations": [
    {"id": "timeout", "kind": "binder", "binding": "demo.timeout", "type": "duration", "export": "value"}
  ]
}
```

Generate the plan, activate startup capture with system properties, and verify the snapshot. Use new output paths for each run. Keep both plan and authorization files in caller-controlled storage.

```sh
configverity prepare spring-contract.yml candidate -o spring-plan.json
java -Dconfigverity.startup.enabled=true \
  -Dconfigverity.startup.plan=spring-plan.json \
  -Dconfigverity.startup.authorization=spring-authorization.json \
  -Dconfigverity.startup.output=spring-snapshot.json \
  -jar "$fixture_jar" --demo.timeout=1000ms
configverity verify spring-contract.yml spring-snapshot.json --format json
```

Startup capture writes the digest-bound snapshot when Spring publishes its ready event. The fixture then closes its context. Verification returns exit 0 with outcome `pass` because `1000ms` and `1s` normalize to the same duration. A different duration violates `expected-timeout`. With startup capture disabled, the listener creates no snapshot.

## Choose how to observe the application

- **Environment** reads the selected effective scalar through Spring's Environment API. Candidate source categories can be available even when effective provenance is unknown.
- **Binder** performs a fresh typed conversion and supports selected scalars and lists. Recognized text-resource origins can include line and column without the path or resource name.
- **Existing application objects** require explicit suppliers registered by physical binding ID. Use them for a value already bound by the application, a component setting, activation, or component identity. The collector does not look up arbitrary beans.

Both the capture plan and authorization must grant value export. An unapproved selection is unavailable. A binding whose raw evidence could expose an unauthorized placeholder is protected. See the protocol for the distinction between presence, missing, protected, and unavailable states. [Protocol](protocol.md#identity-and-normalization)

Startup capture is useful for selected Spring observations. For explicit capture in application code, call `ConfigVerity.capture(context, planPath, authorizationPath, snapshotPath, suppliers, clock)` with an initialized configurable application context. The caller owns the context and supplies side-effect-free readers. Use a new snapshot path in an existing trusted directory that supports hard links. [Java API](compatibility.md#java-public-api)

For an application that already owns a Hikari data source, you can register its getters as component suppliers. ConfigVerity requires no Hikari dependency. Choose logical bindings supported by your contract and authorize them separately.

```java
Map<String, Supplier<?>> suppliers = Map.of(
        "hikari.pool.maximum", dataSource::getMaximumPoolSize,
        "hikari.connection.timeout", () -> Duration.ofMillis(dataSource.getConnectionTimeout()));
```
