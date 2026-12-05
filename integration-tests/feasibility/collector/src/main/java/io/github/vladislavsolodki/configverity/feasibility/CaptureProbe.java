package io.github.vladislavsolodki.configverity.feasibility;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.Map;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.ApplicationListener;
import tools.jackson.databind.json.JsonMapper;

/** Records the feasibility fixture's bound duration and private input presence. */
public final class CaptureProbe implements ApplicationListener<ApplicationReadyEvent> {
    /**
     * Publishes evidence only when the harness supplies an output path. The private
     * input is represented by its presence state.
     *
     * @param event Spring ready event for the fixture application
     * @throws IllegalStateException if evidence publication fails
     */
    @Override
    public void onApplicationEvent(ApplicationReadyEvent event) {
        String destination = System.getenv("FEASIBILITY_CAPTURE_FILE");
        if (destination == null) {
            return;
        }
        var environment = event.getApplicationContext().getEnvironment();
        var duration = Binder.get(environment).bind("fixture.routing.window", Duration.class).get();
        var token = System.getenv("FEASIBILITY_PRIVATE_TOKEN");
        var snapshot = Map.of(
                "routing.window", Map.of("kind", "binder", "type", "duration", "nanoseconds", duration.toNanos()),
                "routing.private-alias", Map.of("state", token == null ? "missing" : "protected"));
        Path target = Path.of(destination);
        try {
            Path stage = Files.createTempFile(target.getParent(), "capture-", ".json");
            try {
                new JsonMapper().writeValue(stage.toFile(), snapshot);
                Files.move(stage, target, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(stage);
            }
        } catch (IOException failure) {
            throw new IllegalStateException("Feasibility capture failed");
        }
    }
}
