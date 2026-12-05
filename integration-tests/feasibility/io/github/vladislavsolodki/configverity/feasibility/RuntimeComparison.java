package io.github.vladislavsolodki.configverity.feasibility;

import io.github.vladislavsolodki.configverity.ConfigVerity;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

/** Runs collector and direct Spring inspection against the same synthetic context. */
@SpringBootConfiguration
public class RuntimeComparison {
    /** Property whose value stays stable while its source changes. */
    private static final String SCOPE_PROPERTY = "bench.scope";

    /**
     * Creates the executor observed by the benchmark, using the setting consumed by the application.
     *
     * @param environment source of the required integer pool setting
     * @return executor managed by the fixture's Spring context
     */
    @Bean
    ThreadPoolTaskExecutor executor(ConfigurableEnvironment environment) {
        var executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(environment.getRequiredProperty("bench.pool.actual", Integer.class));
        return executor;
    }

    /**
     * Runs one inspection and closes the fixture context on exit.
     *
     * @param args harness arguments containing mode, output, plan, authorization, property name and Spring options
     * @throws Exception if startup or evidence publication fails
     */
    public static void main(String[] args) throws Exception {
        var application = new SpringApplication(RuntimeComparison.class);
        application.setWebApplicationType(WebApplicationType.NONE);
        application.setDefaultProperties(Map.of(SCOPE_PROPERTY, "stable"));
        try (var context = application.run(Arrays.copyOfRange(args, 6, args.length))) {
            var executor = context.getBean(ThreadPoolTaskExecutor.class);
            var output = Path.of(args[2]);
            if (args[0].equals("configverity")) {
                ConfigVerity.capture(context, Path.of(args[3]), Path.of(args[4]), output,
                        Map.of("bench.pool.used", executor::getCorePoolSize), Clock.systemUTC());
            } else {
                writeSpringInspection(context.getEnvironment(), executor, args[5], output);
            }
        }
    }

    /**
     * Writes direct Spring measurements in the fixed order consumed by the comparison harness.
     *
     * @param environment configured fixture environment
     * @param executor existing Spring-managed executor
     * @param renamedProperty release-specific key selected by the harness
     * @param output evidence file in the fixture workspace
     * @throws Exception if inspection or writing fails
     */
    private static void writeSpringInspection(ConfigurableEnvironment environment, ThreadPoolTaskExecutor executor,
            String renamedProperty, Path output) throws Exception {
        var binder = Binder.get(environment);
        var values = new ArrayList<String>();
        values.add(binder.bind(renamedProperty, String.class).get());
        values.add(Long.toString(binder.bind("bench.window", Duration.class).get().toNanos()));
        values.add(binder.bind(SCOPE_PROPERTY, String.class).get());
        values.add(source(environment, SCOPE_PROPERTY));
        values.add(Integer.toString(binder.bind("bench.pool.configured", Integer.class).get()));
        values.add(Integer.toString(executor.getCorePoolSize()));
        Files.write(output, values);
    }

    /**
     * Looks up the first matching Spring property source for the direct comparison.
     *
     * @param environment configured fixture environment
     * @param name canonical Spring property name
     * @return underlying Spring property-source name
     * @throws IllegalStateException if no matching property source is found
     */
    private static String source(ConfigurableEnvironment environment, String name) {
        var key = ConfigurationPropertyName.of(name);
        for (var source : ConfigurationPropertySources.get(environment)) {
            if (source.getConfigurationProperty(key) != null && source.getUnderlyingSource() instanceof PropertySource<?> propertySource) {
                return propertySource.getName();
            }
        }
        throw new IllegalStateException("configuration origin unavailable");
    }
}
