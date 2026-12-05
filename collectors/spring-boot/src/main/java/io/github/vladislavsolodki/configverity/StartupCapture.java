package io.github.vladislavsolodki.configverity;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Captures a selected Spring Boot snapshot when the application is ready and startup capture is explicitly enabled.
 * The listener reads JVM system properties and supplies no application-object observations. Use
 * {@link ConfigVerity} for capture with application-owned suppliers.
 */
public final class StartupCapture implements ApplicationListener<ApplicationReadyEvent> {
    /** Creates the stateless listener used by Spring Boot's startup registration. */
    public StartupCapture() {
        // Spring creates the listener before readiness; configuration is read only when the ready event arrives.
    }

    /**
     * Writes the configured snapshot on application readiness. When disabled, the listener does not inspect
     * the event or access the configured files. When enabled, it requires the plan, authorization, and output
     * system properties. Capture failures produce a fixed diagnostic so underlying errors cannot disclose values.
     *
     * @param event ready event containing the initialized application context when capture is enabled
     * @throws IllegalStateException if enabled capture lacks a required setting or cannot complete
     */
    @Override
    public void onApplicationEvent(ApplicationReadyEvent event) {
        if (!"true".equals(System.getProperty("configverity.startup.enabled"))) {
            return;
        }
        String plan = System.getProperty("configverity.startup.plan");
        String authorization = System.getProperty("configverity.startup.authorization");
        String output = System.getProperty("configverity.startup.output");
        if (plan == null || authorization == null || output == null) {
            throw new IllegalStateException("ConfigVerity startup capture requires an authorized plan and output");
        }
        try {
            ConfigVerity.capture(event.getApplicationContext(), Path.of(plan), Path.of(authorization), Path.of(output),
                    Map.of(), Clock.systemUTC());
        } catch (IOException | RuntimeException failure) {
            throw new IllegalStateException("ConfigVerity startup capture failed");
        }
    }
}
