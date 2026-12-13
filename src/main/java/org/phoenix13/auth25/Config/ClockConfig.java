package org.phoenix13.auth25.Config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration
public class ClockConfig {

    // Injecting a Clock makes session expiry testable.
    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
