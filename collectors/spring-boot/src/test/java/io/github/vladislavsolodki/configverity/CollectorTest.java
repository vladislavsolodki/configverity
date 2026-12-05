package io.github.vladislavsolodki.configverity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Configuration;

/** Exercises the packaged collector API against initialized Spring applications. */
class CollectorTest {
    /** Mixed lookups exercise value, protection, missing grants, and programmatic activation together. */
    private static final String SELECTIONS = """
            [
              {"id":"private","kind":"environment","binding":"routing.private-alias","type":"string","export":"value"},
              {"id":"window","kind":"binder","binding":"routing.window","type":"duration","export":"value"},
              {"id":"unauthorized","kind":"environment","binding":"routing.secret","type":"string","export":"value"},
              {"id":"component","kind":"componentActivation","binding":"routing","type":"activation","export":"value"}
            ]
            """;

    /** Keeps capture inputs and outputs private to each fixture. */
    @TempDir
    Path directory;

    /** Verifies permitted typed values while ensuring the protected and unauthorized inputs never appear. */
    @Test
    void capturesSelectedValuesAndWithholdsProtectedData() throws IOException {
        Path request = directory.resolve("capture.json");
        Path policy = directory.resolve("authorization.json");
        Path snapshot = directory.resolve("snapshot.json");
        Files.writeString(request, plan(SELECTIONS));
        var allowed = StrictJson.read(request).getAsJsonArray("observations");
        allowed.remove(2);
        Files.writeString(policy, authorization(allowed.toString()));
        var clock = Clock.fixed(Instant.parse("2026-12-02T00:00:00Z"), ZoneOffset.UTC);
        try (var context = new SpringApplicationBuilder(Fixture.class).web(WebApplicationType.NONE).properties(
                "routing.window=1000ms", "routing.secret=synthetic-test-secret",
                "routing.private-alias=${routing.secret}").run()) {
            ConfigVerity.capture(context, request, policy, snapshot, Map.of("routing", () -> true), clock);
            assertThatThrownBy(() -> ConfigVerity.capture(context, request, policy, snapshot, Map.of(), clock))
                    .isInstanceOf(IOException.class);
        }
        var result = StrictJson.read(snapshot);
        assertThat(result.get("capturePlan").getAsString()).isEqualTo(StrictJson.digest(StrictJson.read(request)));
        assertThat(result.get("capturedAt").getAsString()).isEqualTo("2026-12-02T00:00:00Z");
        assertThat(Files.readString(snapshot)).doesNotContain("synthetic-test-secret", "routing.secret");
        assertThat(result.getAsJsonArray("observations").get(0).getAsJsonObject().get("value").getAsBoolean()).isTrue();
        assertThat(result.getAsJsonArray("observations").get(1).getAsJsonObject().get("state").getAsString()).isEqualTo("protected");
        assertThat(result.getAsJsonArray("observations").get(2).getAsJsonObject().get("state").getAsString()).isEqualTo("unavailable");
        assertThat(result.getAsJsonArray("observations").get(3).getAsJsonObject().get("value").getAsString()).isEqualTo("1000000000ns");
    }

    /** Prevents ambiguity or silent acceptance when a selection disagrees with the capture schema. */
    @Test
    void rejectsDuplicateUnknownAndMalformedSelections() throws IOException {
        Path request = directory.resolve("capture.json");
        Files.writeString(request, "{\"kind\":\"capturePlan\",\"kind\":\"capturePlan\"}");
        assertThatThrownBy(() -> StrictJson.read(request)).isInstanceOf(IOException.class);
        Files.writeString(request, "{\"value\":\"\\uD800\"}");
        assertThatThrownBy(() -> StrictJson.read(request)).isInstanceOf(IOException.class);
        Files.writeString(request, "{\"value\":1e4}");
        assertThatThrownBy(() -> StrictJson.read(request)).isInstanceOf(IOException.class);
        Files.writeString(request, "{\"value\":1,\"extra\":2}");
        var document = StrictJson.read(request);
        assertThatThrownBy(() -> StrictJson.fields(document, "value")).isInstanceOf(IOException.class);
    }

    /** Checks the common digest vector used by Java capture and Go verification. */
    @Test
    void matchesTheSharedCaptureDigest() throws IOException {
        var vector = StrictJson.read(Path.of("..", "..", "schemas", "vectors", "capture-plan.json"));
        assertThat(StrictJson.digest(vector.get("document"))).isEqualTo(vector.get("digest").getAsString());
    }

    /** A protected list element blocks export, and a supplier failure cannot leak an exception message. */
    @Test
    void typedListsWithholdUnverifiedPlaceholderElementsAndSupplierErrors() throws IOException {
        String selection = """
                [
                  {"id":"safe","kind":"binder","binding":"routing.safe","type":"list:duration","export":"value"},
                  {"id":"private","kind":"binder","binding":"routing.protected","type":"list:string","export":"value"},
                  {"id":"failure","kind":"componentSetting","binding":"broken","type":"string","export":"value"}
                ]
                """;
        Path request = directory.resolve("capture.json");
        Path policy = directory.resolve("authorization.json");
        Path result = directory.resolve("result.json");
        Files.writeString(request, plan(selection));
        Files.writeString(policy, authorization(selection));
        try (var context = new SpringApplicationBuilder(Fixture.class).web(WebApplicationType.NONE).properties(
                "routing.safe[0]=1s", "routing.safe[1]=1000ms", "routing.protected[0]=${private.token}",
                "private.token=synthetic-hidden-list-value").run()) {
            ConfigVerity.capture(context, request, policy, result,
                    Map.of("broken", () -> { throw new IllegalStateException("synthetic-exception-data"); }),
                    Clock.systemUTC());
        }
        var readings = StrictJson.read(result).getAsJsonArray("observations");
        assertThat(readings.get(0).getAsJsonObject().get("state").getAsString()).isEqualTo("invalid");
        assertThat(readings.get(1).getAsJsonObject().get("state").getAsString()).isEqualTo("protected");
        assertThat(readings.get(2).getAsJsonObject().getAsJsonArray("value").toString())
                .isEqualTo("[\"1000000000ns\",\"1000000000ns\"]");
        assertThat(Files.readString(result)).doesNotContain("synthetic-hidden-list-value", "synthetic-exception-data");
    }

    /** Presence offers narrower disclosure, and grants cannot be reused across release identities. */
    @Test
    void distinguishesAuthorizedPresenceFromValueAndRejectsCaptureForAnotherRelease() throws IOException {
        String selection = """
                [
                  {"id":"count","kind":"componentSetting","binding":"pool-count","type":"integer","export":"value"},
                  {"id":"present","kind":"binder","binding":"routing.secret","type":"presence","export":"value"},
                  {"id":"absent","kind":"environment","binding":"routing.missing","type":"presence","export":"value"}
                ]
                """;
        Path request = directory.resolve("capture.json");
        Path policy = directory.resolve("authorization.json");
        Path result = directory.resolve("result.json");
        Files.writeString(request, plan(selection));
        Files.writeString(policy, authorization(selection).replace("\"current\"", "\"wrong-release\""));
        try (var context = new SpringApplicationBuilder(Fixture.class).web(WebApplicationType.NONE).properties(
                "routing.secret=synthetic-presence-token").run()) {
            assertThatThrownBy(() -> ConfigVerity.capture(context, request, policy, result, Map.of(), Clock.systemUTC()))
                    .isInstanceOf(IOException.class);
            assertThat(Files.exists(result)).isFalse();
            Files.writeString(policy, authorization(selection));
            ConfigVerity.capture(context, request, policy, result, Map.of("pool-count", () -> 9), Clock.systemUTC());
        }
        var readings = StrictJson.read(result).getAsJsonArray("observations");
        assertThat(readings.get(0).getAsJsonObject().get("state").getAsString()).isEqualTo("missing");
        assertThat(readings.get(1).getAsJsonObject().get("value").getAsString()).isEqualTo("9");
        assertThat(readings.get(2).getAsJsonObject().get("value").getAsString()).isEqualTo("present");
        assertThat(Files.readString(result)).doesNotContain("synthetic-presence-token");
    }

    /** Effective values and allowed source coordinates are useful without exposing file paths. */
    @Test
    void capturesSelectedEnvironmentValuesAndSafeFileLocations() throws IOException {
        String selection = """
                [
                  {"id":"mode","kind":"environment","binding":"routing.mode","type":"string","export":"value"},
                  {"id":"pool","kind":"binder","binding":"routing.pool","type":"integer","export":"value"},
                  {"id":"list","kind":"environment","binding":"routing.mode","type":"list:string","export":"value"}
                ]
                """;
        Path request = directory.resolve("capture.json");
        Path policy = directory.resolve("authorization.json");
        Path result = directory.resolve("result.json");
        Path file = directory.resolve("synthetic-sensitive-path.properties");
        Files.writeString(request, plan(selection));
        Files.writeString(policy, authorization(selection));
        Files.writeString(file, "routing.mode=fast\nrouting.pool=7\n");
        try (var context = new SpringApplicationBuilder(Fixture.class).web(WebApplicationType.NONE).run(
                "--spring.config.location=" + file.toUri())) {
            ConfigVerity.capture(context, request, policy, result, Map.of(), Clock.systemUTC());
        }
        var readings = StrictJson.read(result).getAsJsonArray("observations");
        var pool = readings.get(2).getAsJsonObject();
        assertThat(readings.get(0).getAsJsonObject().get("state").getAsString()).isEqualTo("unavailable");
        assertThat(readings.get(1).getAsJsonObject().get("value").getAsString()).isEqualTo("fast");
        assertThat(pool.get("value").getAsString()).isEqualTo("7");
        assertThat(pool.get("source").getAsString()).isEqualTo("externalFile");
        assertThat(pool.getAsJsonObject("location").get("line").getAsInt()).isEqualTo(2);
        assertThat(pool.getAsJsonObject("location").get("column").getAsInt()).isPositive();
        assertThat(Files.readString(result)).doesNotContain("synthetic-sensitive-path.properties");
    }

    /** Wraps supplied JSON observations with the fixture plan identity. */
    private static String plan(String observations) {
        return """
                {"schemaVersion":1,"kind":"capturePlan","application":"routing","release":"current","observations":%s}
                """.formatted(observations);
    }

    /** Wraps approved JSON observations with the fixture deployment identity and profile allowlist. */
    private static String authorization(String observations) {
        return """
                {"schemaVersion":1,"kind":"captureAuthorization","application":"routing","release":"current",
                 "environment":"test","instance":"replica","profiles":["default"],"observations":%s}
                """.formatted(observations);
    }

    /** Minimal Spring configuration without unrelated beans or a server. */
    @Configuration(proxyBeanMethods = false)
    static class Fixture {}
}
