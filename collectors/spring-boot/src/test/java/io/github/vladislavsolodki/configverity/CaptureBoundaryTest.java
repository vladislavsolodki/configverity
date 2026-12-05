package io.github.vladislavsolodki.configverity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.env.OriginTrackedMapPropertySource;
import org.springframework.boot.origin.OriginTrackedValue;
import org.springframework.boot.origin.TextResourceOrigin;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.util.unit.DataSize;

/** Exercises capture validation, disclosure, and filesystem boundaries with synthetic Spring contexts. */
class CaptureBoundaryTest {
    /** Observation kind exercised by synthetic application suppliers. */
    private static final String SETTING = "componentSetting";
    /** Field containing selected bindings or the captured observation records. */
    private static final String OBSERVATIONS = "observations";
    /** Field and export mode used to assert the disclosed representation. */
    private static final String VALUE = "value";

    /** Isolates capture inputs and the exclusive snapshot output for each test. */
    @TempDir
    Path directory;

    /** Rejects incompatible protocol headers and incomplete selections before capture proceeds. */
    @Test
    void rejectsMalformedPlanHeaderAndSelections() {
        List<Consumer<JsonObject>> invalid = List.of(
                plan -> plan.addProperty("schemaVersion", "1"),
                plan -> plan.add("schemaVersion", new JsonArray()),
                plan -> plan.addProperty("schemaVersion", 2),
                plan -> plan.addProperty("kind", "snapshot"),
                plan -> plan.addProperty("application", "bad identity"),
                plan -> plan.add("release", JsonNull.INSTANCE),
                plan -> plan.addProperty("extra", "ignored"),
                plan -> plan.addProperty(OBSERVATIONS, 1),
                plan -> plan.getAsJsonArray(OBSERVATIONS).add(42),
                plan -> plan.getAsJsonArray(OBSERVATIONS).add(selected(plan).deepCopy()));
        for (var mutate : invalid) {
            rejectPlan(mutate);
        }
    }

    /** Rejects descriptors that cannot safely identify a supported reader and binding. */
    @Test
    void rejectsUnrecognizedSelectionKindsAndMalformedBindings() {
        Map<String, List<String>> invalid = Map.of(
                "kind", List.of("unknown"),
                "export", List.of("unknown"),
                "type", List.of("unknown", "list:unknown", "list:presence"),
                "binding", List.of("", "x".repeat(513), "tab\tkey", "del\u007fkey"));
        for (var field : invalid.entrySet()) {
            for (String value : field.getValue()) {
                rejectPlan(plan -> selected(plan).addProperty(field.getKey(), value));
            }
        }
    }

    /** Invalid grants fail validation, and an unapproved profile prevents disclosure of profile names. */
    @Test
    void rejectsMalformedAuthorizationAndWithholdsUnapprovedProfiles() throws IOException {
        var plan = plan(List.of());
        for (var value : List.of(
                new JsonPrimitive(true), array(new JsonObject()), array(new JsonPrimitive(1)),
                array(new JsonPrimitive("bad name")), array(new JsonPrimitive("default"), new JsonPrimitive("default")))) {
            var authorization = authorize(plan);
            authorization.add("profiles", value);
            assertThatThrownBy(() -> capture(plan, authorization, Map.of())).isInstanceOf(IOException.class);
        }
        for (String field : List.of("application", "release", "kind")) {
            var incompatible = authorize(plan);
            incompatible.addProperty(field, "another");
            assertThatThrownBy(() -> capture(plan, incompatible, Map.of())).isInstanceOf(IOException.class);
        }
        var noDefaults = authorize(plan);
        noDefaults.add("profiles", new JsonArray());
        var snapshot = capture(plan, noDefaults, Map.of());
        assertThat(snapshot.get("profilesKnown").getAsBoolean()).isFalse();
        assertThat(snapshot.has("defaultProfiles")).isFalse();
        var unapprovedActive = capture(plan, authorize(plan), Map.of(),
                environment -> environment.setActiveProfiles("synthetic-profile"));
        assertThat(unapprovedActive.get("profilesKnown").getAsBoolean()).isFalse();
        assertThat(unapprovedActive.toString()).doesNotContain("synthetic-profile");
    }

    /** Verifies exact typed representations and rejects values outside the declared supplier type. */
    @Test
    void encodesExactSupplierValuesAndRefusesUnsupportedValues() throws IOException {
        Map<String, Fixture> fixtures = new LinkedHashMap<>();
        fixtures.put("decimal", new Fixture("decimal", new BigDecimal("1.234567890123456789"), "1.234567890123456789"));
        fixtures.put("data", new Fixture("dataSize", DataSize.ofKilobytes(2), "2048B"));
        fixtures.put("identity", new Fixture("identity", "pool-1", "pool-1"));
        fixtures.put("bad-id", new Fixture("identity", "bad id", null));
        fixtures.put("huge", new Fixture("integer", BigInteger.TEN.pow(130), null));
        fixtures.put("wrong-integer", new Fixture("integer", 0.1, null));
        fixtures.put("long", new Fixture("integer", 3L, "3"));
        fixtures.put("short", new Fixture("integer", (short) 4, "4"));
        fixtures.put("byte", new Fixture("integer", (byte) 5, "5"));
        fixtures.put("too-many", new Fixture("list:string", java.util.Collections.nCopies(4097, "x"), null));
        fixtures.put("not-list", new Fixture("list:string", "wrong", null));
        var selections = fixtures.entrySet().stream()
                .map(item -> selection(item.getKey(), SETTING, item.getValue().type(), item.getKey(), VALUE)).toList();
        Map<String, Supplier<?>> suppliers = new LinkedHashMap<>();
        fixtures.forEach((id, value) -> suppliers.put(id, value::input));
        var snapshot = observe(selections, suppliers);
        fixtures.forEach((id, fixture) -> assertFixture(snapshot.get(id), fixture.expected()));
    }

    /** A denied selection cannot invoke a callback or observe its application-owned value. */
    @Test
    void appliesGrantsBeforeCallingSuppliers() throws IOException {
        var selections = List.of(selection("absent", SETTING, "string", "absent", VALUE),
                selection("masked", SETTING, "string", "masked", VALUE),
                selection("null", SETTING, "string", "null", VALUE),
                selection("present", SETTING, "presence", "present", VALUE),
                selection("unsafe", SETTING, "string", "unsafe", VALUE),
                selection("withheld", SETTING, "string", "withheld", "presence"));
        var plan = plan(selections);
        var authorization = authorize(plan);
        authorization.getAsJsonArray(OBSERVATIONS).get(1).getAsJsonObject().addProperty("export", "presence");
        authorization.getAsJsonArray(OBSERVATIONS).get(4).getAsJsonObject().addProperty("binding", "different");
        var result = observations(capture(plan, authorization, Map.of(
                "masked", () -> "synthetic-secret",
                "null", () -> null,
                "present", () -> "synthetic-secret",
                "unsafe", () -> { throw new AssertionError("mismatched grant was invoked"); },
                "withheld", () -> "synthetic-secret")));
        assertThat(states(result)).containsExactlyInAnyOrderEntriesOf(Map.of(
                "absent", "unavailable", "masked", "protected", "null", "null",
                "present", "present", "unsafe", "unavailable", "withheld", "protected"));
        assertThat(result.get("present").get(VALUE).getAsString()).isEqualTo("present");
        assertThat(result.toString()).doesNotContain("synthetic-secret");
    }

    /** Missing and unsafe evidence remains explicit, and oversized output never becomes a snapshot. */
    @Test
    void missingUnsafeAndOversizedInputsStayBounded() throws IOException {
        var selections = List.of(selection("missing", "environment", "string", "routing.absent", VALUE),
                selection("protected", "environment", "string", "routing.value", "presence"),
                selection("unsafe-raw", "binder", "string", "routing.object", VALUE),
                selection("long-list", "binder", "list:string", "routing.list", VALUE));
        var snapshot = capture(plan(selections), authorize(plan(selections)), Map.of(), Map.of(
                "routing.value", "synthetic-secret", "routing.object", new Object(),
                "routing.list", java.util.Collections.nCopies(4097, "x")));
        assertThat(states(observations(snapshot))).containsExactlyInAnyOrderEntriesOf(Map.of(
                "missing", "missing", "protected", "protected", "unsafe-raw", "protected", "long-list", "protected"));
        var many = new ArrayList<JsonObject>();
        Map<String, Supplier<?>> suppliers = new LinkedHashMap<>();
        for (int i = 0; i < 80; i++) {
            String id = "selection-" + i;
            many.add(selection(id, SETTING, "string", id, VALUE));
            suppliers.put(id, () -> "a".repeat(16000));
        }
        var wide = plan(many);
        assertThatThrownBy(() -> capture(wide, authorize(wide), suppliers)).isInstanceOf(IOException.class)
                .hasMessageContaining("size is invalid");
    }

    /** Recognized origins export categories without exposing resource names from the environment. */
    @Test
    void categorizesKnownSourcesWithoutDisclosingResourceNames() throws IOException {
        Map<String, String> sources = Map.of(
                "commandLineArgs", "commandLine",
                "systemEnvironment", "environment",
                "systemProperties", "systemProperties",
                "Config resource 'class path resource [synthetic-path]'", "packaged",
                "Config resource 'file [synthetic-path]'", "externalFile");
        var plan = plan(List.of(selection("source", "binder", "string", "routing.source", VALUE)));
        for (var entry : sources.entrySet()) {
            var origin = new TextResourceOrigin(new ByteArrayResource(new byte[0], "synthetic-path"),
                    new TextResourceOrigin.Location(2, 4));
            var snapshot = capture(plan, authorize(plan), Map.of(), environment -> environment.getPropertySources().addFirst(
                    new OriginTrackedMapPropertySource(entry.getKey(),
                            Map.of("routing.source", OriginTrackedValue.of("selected", origin)))));
            var observed = observations(snapshot).get("source");
            assertThat(observed.get("source").getAsString()).isEqualTo(entry.getValue());
            if (List.of("packaged", "externalFile").contains(entry.getValue())) {
                var location = observed.getAsJsonObject("location");
                assertThat(location.get("line").getAsInt()).isEqualTo(3);
                assertThat(location.get("column").getAsInt()).isEqualTo(5);
            } else {
                assertThat(observed.has("location")).isFalse();
            }
            assertThat(snapshot.toString()).doesNotContain("synthetic-path");
        }
    }

    /** A confirmed file category remains useful when its line and column cannot be exported. */
    @Test
    void retainsFileCategoryWhenOriginCoordinatesAreMissingOrInvalid() throws IOException {
        var plan = plan(List.of(selection("source", "binder", "string", "routing.source", VALUE)));
        var resource = new ByteArrayResource(new byte[0], "synthetic-path");
        var locations = java.util.Arrays.asList(null, new TextResourceOrigin.Location(-1, 0),
                new TextResourceOrigin.Location(0, -1), new TextResourceOrigin.Location(Integer.MAX_VALUE, 0),
                new TextResourceOrigin.Location(0, Integer.MAX_VALUE));
        for (var location : locations) {
            var origin = new TextResourceOrigin(resource, location);
            var snapshot = capture(plan, authorize(plan), Map.of(), environment -> environment.getPropertySources().addFirst(
                    new OriginTrackedMapPropertySource("Config resource 'file [synthetic-path]'",
                            Map.of("routing.source", OriginTrackedValue.of("selected", origin)))));
            var observed = observations(snapshot).get("source");
            assertThat(observed.get("source").getAsString()).isEqualTo("externalFile");
            assertThat(observed.has("location")).isFalse();
            assertThat(snapshot.toString()).doesNotContain("synthetic-path");
        }
    }

    /** A grant for the same ID cannot authorize a different observation kind or type. */
    @Test
    void withholdsSelectionWithMismatchedKindOrType() throws IOException {
        var plan = plan(List.of(selection("kind", SETTING, "string", "kind", VALUE),
                selection("type", SETTING, "string", "type", VALUE)));
        var policy = authorize(plan);
        policy.getAsJsonArray(OBSERVATIONS).get(0).getAsJsonObject().addProperty("kind", "componentIdentity");
        policy.getAsJsonArray(OBSERVATIONS).get(1).getAsJsonObject().addProperty("type", "integer");
        var snapshot = capture(plan, policy, Map.of("kind", () -> "synthetic-private", "type", () -> "synthetic-private"));
        assertThat(states(observations(snapshot))).containsExactlyInAnyOrderEntriesOf(
                Map.of("kind", "unavailable", "type", "unavailable"));
        assertThat(snapshot.toString()).doesNotContain("synthetic-private");
    }

    /** Distinct states preserve the difference between absent, unsupported, and withheld evidence. */
    @Test
    void distinguishesMissingUnavailableAndProtectedRuntimeValues() throws IOException {
        var plan = plan(List.of(
                selection("environment-list", "environment", "list:string", "routing.list", VALUE),
                selection("binder-list", "binder", "list:string", "routing.list", VALUE),
                selection("absent-list", "binder", "list:string", "routing.absent-list", VALUE),
                selection("protected-list", "binder", "list:string", "routing.protected-list", VALUE),
                selection("nested-list", "binder", "list:string", "routing.nested-list", VALUE),
                selection("boolean", "environment", "boolean", "routing.enabled", VALUE),
                selection("unresolved", "environment", "string", "routing.unresolved", VALUE),
                selection("presence", "environment", "presence", "routing.list", VALUE),
                selection("absent-presence", "binder", "presence", "routing.absent", VALUE)));
        var values = new LinkedHashMap<String, Object>();
        values.put("routing.list", List.of("first", "second"));
        values.put("routing.protected-list[0]", "${synthetic-secret}");
        values.put("routing.nested-list", List.of(List.of("synthetic-secret")));
        values.put("routing.unresolved", null);
        values.put("routing.enabled", true);
        var snapshot = capture(plan, authorize(plan), Map.of(), values);
        var observed = observations(snapshot);
        assertThat(states(observed)).containsExactlyInAnyOrderEntriesOf(Map.of(
                "environment-list", "unavailable", "binder-list", "present", "absent-list", "missing",
                "protected-list", "protected", "nested-list", "protected", "unresolved", "unavailable",
                "presence", "present", "absent-presence", "missing", "boolean", "present"));
        assertThat(observed.get("binder-list").getAsJsonArray(VALUE))
                .containsExactly(new JsonPrimitive("first"), new JsonPrimitive("second"));
        assertThat(snapshot.toString()).doesNotContain("synthetic-secret");
    }

    /** The collector rejects an output parent that is itself a symbolic link. */
    @Test
    void rejectsWritingThroughSymlinkedOutputDirectory() throws IOException {
        var plan = plan(List.of());
        var planPath = Files.writeString(directory.resolve("plan.json"), plan.toString());
        var authorization = Files.writeString(directory.resolve("authorization.json"), authorize(plan).toString());
        var target = Files.createDirectory(directory.resolve("target"));
        var link = Files.createSymbolicLink(directory.resolve("link"), target);
        try (var context = new GenericApplicationContext()) {
            assertThatThrownBy(() -> ConfigVerity.capture(context, planPath, authorization,
                    link.resolve("snapshot.json"), Map.of(), Clock.systemUTC())).isInstanceOf(IOException.class);
        }
        assertThat(target.resolve("snapshot.json")).doesNotExist();
    }

    /** Mutates one otherwise valid plan so the asserted rejection isolates that boundary. */
    private void rejectPlan(Consumer<JsonObject> mutate) {
        var trustedPlan = plan(List.of(selection("test", SETTING, "string", "test", VALUE)));
        var candidate = trustedPlan.deepCopy();
        mutate.accept(candidate);
        assertThatThrownBy(() -> capture(candidate, authorize(trustedPlan), Map.of())).isInstanceOf(IOException.class);
    }

    /** Selects the first observation in a single-selection fixture. */
    private static JsonObject selected(JsonObject document) {
        return document.getAsJsonArray(OBSERVATIONS).get(0).getAsJsonObject();
    }

    /** Checks whether a fixture exports the expected value or records rejected evidence. */
    private static void assertFixture(JsonObject item, String expected) {
        if (expected == null) {
            assertThat(item.get("state").getAsString()).isEqualTo("invalid");
            assertThat(item.has(VALUE)).isFalse();
        } else {
            assertThat(item.get(VALUE).getAsString()).isEqualTo(expected);
        }
    }

    /** Captures supplier observations under a matching grant and indexes them by ID. */
    private Map<String, JsonObject> observe(List<JsonObject> selections, Map<String, Supplier<?>> suppliers) throws IOException {
        var plan = plan(selections);
        return observations(capture(plan, authorize(plan), suppliers));
    }

    /** Captures with the fixture's default Spring environment. */
    private JsonObject capture(JsonObject plan, JsonObject authorization, Map<String, Supplier<?>> suppliers) throws IOException {
        return capture(plan, authorization, suppliers, Map.of());
    }

    /** Installs synthetic property inputs before invoking the collector. */
    private JsonObject capture(JsonObject plan, JsonObject authorization, Map<String, Supplier<?>> suppliers, Map<String, Object> input)
            throws IOException {
        return capture(plan, authorization, suppliers,
                environment -> environment.getPropertySources().addFirst(new MapPropertySource("fixture", input)));
    }

    /** Owns the fixture context and temp files so tests exercise actual capture I/O. */
    private JsonObject capture(JsonObject plan, JsonObject authorization, Map<String, Supplier<?>> suppliers,
            Consumer<ConfigurableEnvironment> configure) throws IOException {
        var draft = Files.createTempDirectory(directory, "attempt-");
        var planPath = Files.writeString(draft.resolve("plan.json"), plan.toString());
        var authorizationPath = Files.writeString(draft.resolve("authorization.json"), authorization.toString());
        var output = draft.resolve("snapshot.json");
        try (var context = new GenericApplicationContext()) {
            configure.accept(context.getEnvironment());
            ConfigVerity.capture(context, planPath, authorizationPath, output, suppliers, Clock.systemUTC());
        }
        return StrictJson.read(output);
    }

    /** Builds a version 1 capture plan from the supplied synthetic observations. */
    private static JsonObject plan(List<JsonObject> observations) {
        var plan = new JsonObject();
        plan.addProperty("schemaVersion", 1);
        plan.addProperty("kind", "capturePlan");
        plan.addProperty("application", "routing");
        plan.addProperty("release", "current");
        plan.add(OBSERVATIONS, array(observations.toArray(JsonObject[]::new)));
        return plan;
    }

    /** Builds the matching baseline grant for tests that subsequently narrow or alter it. */
    private static JsonObject authorize(JsonObject plan) {
        var result = plan.deepCopy();
        result.addProperty("kind", "captureAuthorization");
        result.addProperty("environment", "lab");
        result.addProperty("instance", "test");
        result.add("profiles", array(new JsonPrimitive("default")));
        return result;
    }

    /** Assembles a selection without validation so negative inputs can reach the collector. */
    private static JsonObject selection(String id, String kind, String type, String binding, String export) {
        var item = new JsonObject();
        item.addProperty("id", id);
        item.addProperty("kind", kind);
        item.addProperty("type", type);
        item.addProperty("binding", binding);
        item.addProperty("export", export);
        return item;
    }

    /** Indexes emitted observations by logical ID for order-independent assertions. */
    private static Map<String, JsonObject> observations(JsonObject snapshot) {
        Map<String, JsonObject> results = new LinkedHashMap<>();
        snapshot.getAsJsonArray(OBSERVATIONS).forEach(item -> {
            var observation = item.getAsJsonObject();
            results.put(observation.get("id").getAsString(), observation);
        });
        return results;
    }

    /** Projects the emitted states for compact comparisons across boundary cases. */
    private static Map<String, String> states(Map<String, JsonObject> observations) {
        Map<String, String> states = new LinkedHashMap<>();
        observations.forEach((id, value) -> states.put(id, value.get("state").getAsString()));
        return states;
    }

    /** Preserves the order of explicitly supplied JSON fixture entries. */
    private static JsonArray array(com.google.gson.JsonElement... values) {
        var result = new JsonArray();
        for (var value : values) {
            result.add(value);
        }
        return result;
    }

    /**
     * Sample supplier input and attempted export under a selected type.
     * @param type declared protocol representation
     * @param input value returned by the synthetic supplier
     * @param expected expected serialized value, or null for a rejected input
     */
    private record Fixture(String type, Object input, String expected) {}
}
