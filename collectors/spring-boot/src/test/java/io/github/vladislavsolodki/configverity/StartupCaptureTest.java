package io.github.vladislavsolodki.configverity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.support.GenericApplicationContext;

/** Tests startup capture with an exclusive JVM property lock to avoid inter-test interference. */
@ResourceLock(Resources.SYSTEM_PROPERTIES)
class StartupCaptureTest {
    /** Namespace of the JVM properties read by startup capture. */
    private static final String PREFIX = "configverity.startup.";
    /** Complete set of options whose process-wide values are saved and restored. */
    private static final List<String> OPTIONS = List.of("enabled", "plan", "authorization", "output");
    /** Original values, including null for properties that were unset. */
    private final Map<String, String> original = new HashMap<>();
    /** Listener driven with synthetic readiness events under the property lock. */
    private final StartupCapture listener = new StartupCapture();

    /** Separate plan, grant, and output paths for each startup scenario. */
    @TempDir
    Path directory;

    /** Preserves existing startup properties and begins from a disabled listener. */
    @BeforeEach
    void saveStartupProperties() {
        for (String option : OPTIONS) {
            original.put(option, System.clearProperty(PREFIX + option));
        }
    }

    /** Restores the JVM property state for unrelated tests. */
    @AfterEach
    void restoreStartupProperties() {
        original.forEach(this::set);
    }

    /** A null event establishes that disabled capture returns before consulting the application. */
    @Test
    void disabledListenerDoesNotConsultAnEventOrFiles() {
        assertThatCode(() -> listener.onApplicationEvent(null)).doesNotThrowAnyException();
    }

    /** Explicit enabling cannot proceed with a missing plan, authorization, or output setting. */
    @Test
    void requiresEachStartupArgument() {
        set("enabled", "true");
        for (String option : OPTIONS.subList(1, OPTIONS.size())) {
            OPTIONS.subList(1, OPTIONS.size()).forEach(name -> set(name, name.equals(option) ? null : "fixture"));
            assertThatThrownBy(() -> listener.onApplicationEvent(null)).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("requires an authorized plan");
        }
    }

    /** Successful readiness writes the snapshot, while capture failures reveal only the fixed diagnostic. */
    @Test
    void capturesOnReadyAndRedactsStartupFailures() throws Exception {
        var plan = directory.resolve("plan.json");
        var authorization = directory.resolve("authorization.json");
        var output = directory.resolve("snapshot.json");
        Files.writeString(plan, """
                {"schemaVersion":1,"kind":"capturePlan","application":"routing","release":"current","observations":[]}
                """);
        Files.writeString(authorization, """
                {"schemaVersion":1,"kind":"captureAuthorization","application":"routing","release":"current",
                "environment":"lab","instance":"startup","observations":[],"profiles":["default"]}
                """);
        set("enabled", "true");
        set("plan", plan.toString());
        set("authorization", authorization.toString());
        set("output", output.toString());
        try (var context = new GenericApplicationContext()) {
            var ready = new ApplicationReadyEvent(new SpringApplication(Object.class), new String[0], context, Duration.ZERO);
            listener.onApplicationEvent(ready);
            assertThat(StrictJson.read(output).get("instance").getAsString()).isEqualTo("startup");
            set("authorization", directory.resolve("synthetic-confidential-path").toString());
            assertThatThrownBy(() -> listener.onApplicationEvent(ready)).isInstanceOf(IllegalStateException.class)
                    .hasMessage("ConfigVerity startup capture failed").hasNoCause();
        }
    }

    /**
     * Sets or clears a fixture property within the test's exclusive property lock.
     * @param option suffix in the capture namespace
     * @param value value to set, or null to clear the property
     */
    private void set(String option, String value) {
        if (value == null) {
            System.clearProperty(PREFIX + option);
        } else {
            System.setProperty(PREFIX + option, value);
        }
    }
}
