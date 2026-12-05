package io.github.vladislavsolodki.configveritylab;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** Minimal consumer packaged with the collector for installation and startup tests. */
@SpringBootApplication
public class ConsumerApplication {
    /**
     * Starts the consumer context and exercises the collector ready-event lifecycle.
     *
     * @param args Spring Boot command-line options supplied by the consumer harness
     */
    public static void main(String[] args) {
        try (var context = SpringApplication.run(ConsumerApplication.class, args)) {
            if (!context.isActive()) {
                throw new IllegalStateException("consumer application failed to start");
            }
        }
    }
}
