package com.innowise.academy.authenticationservice.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * HTTP client configuration for calls to other services.
 */
@Configuration
public class WebClientConfig {

    /**
     * Creates the client used to call the User Service.
     *
     * @param builder        the builder auto-configured by Spring Boot
     * @param userServiceUrl base URL of the User Service ({@code user-service.url})
     * @return a client whose relative URIs resolve against the User Service
     */
    @Bean
    public WebClient userServiceWebClient(
            WebClient.Builder builder,
            @Value("${user-service.url}") String userServiceUrl) {
        return builder.baseUrl(userServiceUrl).build();
    }
}
