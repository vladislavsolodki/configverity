package io.github.vladislavsolodki.configverity.feasibility;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Packaged fixture with distinct behavior for the previous and candidate releases. */
@SpringBootApplication
public class RoutingApplication {
    /**
     * Starts the fixture HTTP application.
     *
     * @param args Spring Boot command-line options
     */
    public static void main(String[] args) {
        SpringApplication.run(RoutingApplication.class, args);
    }

    /** Exposes the routing decision used by the deployment and isolation assertions. */
    @RestController
    static final class RoutingController {
        /** Reads the same resolved values that drive the fixture's route decision. */
        private final Environment environment;

        /**
         * Creates a controller for the running application context.
         *
         * @param environment Spring configuration for this fixture instance
         */
        RoutingController(Environment environment) {
            this.environment = environment;
        }

        /**
         * Evaluates the selected route. Bridge mode bypasses the alternate-path regression.
         *
         * @return stable fixture outcome for the current release and settings
         */
        @GetMapping("/route")
        String route() {
            String mode = environment.getProperty("fixture.routing.mode", "primary");
            String configuredToken = environment.getProperty("fixture.routing.secret", "");
            String expectedToken = environment.getProperty("FEASIBILITY_PRIVATE_TOKEN");
            boolean usesAlternate = "alternate".equals(mode)
                    || (!configuredToken.isEmpty() && configuredToken.equals(expectedToken));
            if ("bridge".equals(mode) || !usesAlternate) {
                return "ok";
            }
            if ("previous".equals(environment.getProperty("fixture.release"))) {
                return "legacy-route";
            }
            return Boolean.TRUE.equals(environment.getProperty("fixture.routing.enabled", Boolean.class))
                    ? "interaction-failed" : "ok";
        }
    }
}
