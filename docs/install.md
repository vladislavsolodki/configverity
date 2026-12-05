# Install ConfigVerity

## Install the CLI

1. Download the CLI archive for your platform, `SHA256SUMS`, and `SHA256SUMS.asc` from the [v1.0.0 release](https://github.com/vladislavsolodki/configverity/releases/tag/v1.0.0).
2. Download the public signing key and save it as `configverity-release-key.asc`. Check that its fingerprint is `3B52D64E935D1AC98C6EA50D67640D01B5792C1B`. [Download the release signing key](https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x3B52D64E935D1AC98C6EA50D67640D01B5792C1B)

   ```sh
   gpg --show-keys --with-fingerprint configverity-release-key.asc
   ```

3. Import the verified key and check that GnuPG reports a good signature from that fingerprint. Compare the archive's SHA-256 with its entry in `SHA256SUMS`.

   ```sh
   gpg --import configverity-release-key.asc
   gpg --verify SHA256SUMS.asc SHA256SUMS
   ```

4. Extract the executable, place it on your `PATH`, and run `configverity version` to confirm `1.0.0`.

### Build the CLI from source

Use the Go version in `go.mod`. Run the following from the ConfigVerity source directory.

```sh
go mod verify
go build -trimpath -o configverity ./cmd/configverity
./configverity version
```

The CLI prints `1.0.0`. To install to your Go binary directory, run `go install ./cmd/configverity`. Put `GOBIN` on `PATH`, or use the `bin` directory under the first `GOPATH` entry when `GOBIN` is unset. [Platforms and execution requirements](compatibility.md#protocol-and-platform-boundaries)

## Optional Spring Boot collector

Add the collector from Maven Central. For Maven, add this dependency to your application's POM.

```xml
<dependency>
  <groupId>io.github.vladislavsolodki</groupId>
  <artifactId>configverity-spring-boot</artifactId>
  <version>1.0.0</version>
</dependency>
```

For Gradle Kotlin DSL, use `mavenCentral()` and add the dependency.

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.vladislavsolodki:configverity-spring-boot:1.0.0")
}
```

The collector targets Java 21. Local tests cover Java 21 and 25 with Spring Boot 3.5.16 and 4.2.0. [Capture and verify](spring-boot.md#capture-and-verify-a-runtime-value)

### Stage the collector locally

Use Java 21 or 25 and the checked Gradle wrapper. Stage the collector in a private local Maven repository from the ConfigVerity source directory. Use Python 3 to turn the staging path into a file URL that also handles spaces.

```sh
staging=$(mktemp -d)
(
  cd collectors/spring-boot
  ./gradlew --no-daemon --dependency-verification strict \
    -PstagingDirectory="$staging" publishCollectorPublicationToStagingRepository
)
staging_uri=$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve().as_uri())' "$staging")
export CONFIGVERITY_MAVEN_REPOSITORY="$staging_uri"
printf '%s\n' "$staging_uri"
```

For Maven, add the staging repository to the application's POM alongside the dependency above.

```xml
<repositories>
  <repository>
    <id>configverity-local-staging</id>
    <url>${env.CONFIGVERITY_MAVEN_REPOSITORY}</url>
  </repository>
</repositories>
```

For Gradle Kotlin DSL, scope the staging repository to the collector coordinate and use the dependency above. Keep other dependencies in their ordinary repositories. If the build uses dependency verification, compare the staged checksums and add the reviewed hashes for the artifact, module, and POM.

```kotlin
repositories {
    providers.environmentVariable("CONFIGVERITY_MAVEN_REPOSITORY").orNull?.let { stage ->
        exclusiveContent {
            forRepository { maven { url = uri(stage) } }
            filter { includeModule("io.github.vladislavsolodki", "configverity-spring-boot") }
        }
    }
    mavenCentral()
}
```

The [capture guide](spring-boot.md#capture-and-verify-a-runtime-value) builds and runs an existing application against the local stage.
