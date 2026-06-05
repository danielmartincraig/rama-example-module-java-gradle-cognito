package com.example.api;

import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import reactor.core.publisher.Mono;

/**
 * Minimal test-only controller providing endpoints for security integration tests.
 * Active only during testing via the "integration-test" profile.
 */
@RestController
@Profile("integration-test")
public class TestEndpointController {

    @GetMapping("/api/user/test")
    public Mono<String> userEndpoint() {
        return Mono.just("user-ok");
    }

    @GetMapping("/admin/test")
    public Mono<String> adminEndpoint() {
        return Mono.just("admin-ok");
    }

    @GetMapping("/public/test")
    public Mono<String> publicEndpoint() {
        return Mono.just("public-ok");
    }
}
