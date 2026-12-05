package io.github.vladislavsolodki.configverity.feasibility;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.resttestclient.TestRestTemplate;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureTestRestTemplate;
import org.springframework.boot.test.context.SpringBootTest;

/** Exercises the fixture's existing behavioral assertions over HTTP on a random port. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureTestRestTemplate
class RoutingApplicationTest {
    /** HTTP client bound to the fixture's test port. */
    @Autowired
    TestRestTemplate client;

    /** Requires the route response expected by the fixture's consumers. */
    @Test
    void routeContract() {
        assertThat(client.getForObject("/route", String.class)).isEqualTo("ok");
    }

    /** Checks the named interaction failure independently of the general route assertion. */
    @Test
    void routeInteraction() {
        assertThat(client.getForObject("/route", String.class)).isNotEqualTo("interaction-failed");
    }
}
