# Install ConfigVerity

## Build the CLI from source

Use the Go version in `go.mod`. Run the following from the ConfigVerity source directory.

```sh
go mod verify
go build -trimpath -o configverity ./cmd/configverity
./configverity version
```

The CLI prints `1.0.0`. To install to your Go binary directory, run `go install ./cmd/configverity`. Put `GOBIN` on `PATH`, or use the `bin` directory under the first `GOPATH` entry when `GOBIN` is unset. [Platforms and execution requirements](compatibility.md#protocol-and-platform-boundaries)

## Optional Spring Boot collector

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

For local Maven consumption, add the repository and dependency to the application's POM.

```xml
<repositories>
  <repository>
    <id>configverity-local-staging</id>
    <url>${env.CONFIGVERITY_MAVEN_REPOSITORY}</url>
  </repository>
</repositories>
<dependencies>
  <dependency>
    <groupId>io.github.vladislavsolodki</groupId>
    <artifactId>configverity-spring-boot</artifactId>
    <version>1.0.0</version>
  </dependency>
</dependencies>
```

For Gradle Kotlin DSL, scope the local repository to the collector coordinate. Keep other dependencies in their ordinary repositories. If the build uses dependency verification, compare the staged checksums and add the reviewed hashes for the artifact, module, and POM.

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

dependencies {
    implementation("io.github.vladislavsolodki:configverity-spring-boot:1.0.0")
}
```

The collector targets Java 21. Local tests cover Java 21 and 25 with Spring Boot 3.5.16 and 4.2.0. The capture guide builds and runs an existing application against the local stage. [Capture and verify](spring-boot.md#capture-and-verify-a-runtime-value)

## Install after publication

Version 1.0.0 is unpublished. After publication, resolve the same collector coordinate from Maven Central and omit the temporary local repository. Select the CLI archive for your verified platform from the `v1.0.0` GitHub release. The Linux amd64 archive is `configverity-1.0.0-linux-amd64.tar.gz`. Verify the archive using the signed release checksums, extract the executable, place it on your `PATH`, and run `configverity version`.
