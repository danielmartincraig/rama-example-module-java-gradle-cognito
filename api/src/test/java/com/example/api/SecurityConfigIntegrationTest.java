package com.example.api;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;

import com.nimbusds.jose.JOSEException;

import reactor.core.publisher.Mono;

/**
 * Integration tests for the full Spring Security filter chain.
 * Uses a mocked ReactiveJwtDecoder to control token validation behavior
 * without requiring a real Cognito JWKS endpoint.
 *
 * Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("integration-test")
class SecurityConfigIntegrationTest {

    @LocalServerPort
    private int port;

    private WebTestClient webTestClient;

    @MockitoBean
    private ReactiveJwtDecoder reactiveJwtDecoder;

    @BeforeEach
    void setUp() {
        webTestClient = WebTestClient.bindToServer()
            .baseUrl("http://localhost:" + port)
            .build();
    }

    // --- Helper methods ---

    private Jwt buildJwt(String sub, List<String> groups) {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plusSeconds(3600);
        return Jwt.withTokenValue("mock-token")
            .header("alg", "RS256")
            .header("kid", "test-kid")
            .claim("sub", sub)
            .claim("cognito:groups", groups)
            .claim("client_id", "abc123clientid")
            .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXXXXXXX")
            .issuedAt(issuedAt)
            .expiresAt(expiresAt)
            .build();
    }

    // --- Tests for missing/no Authorization header → 401 ---

    @Test
    @DisplayName("No Authorization header on protected endpoint returns 401 with WWW-Authenticate: Bearer")
    void noAuthHeaderOnProtectedEndpoint_returns401() {
        webTestClient.get().uri("/api/user/test")
            .exchange()
            .expectStatus().isUnauthorized()
            .expectHeader().valueEquals("WWW-Authenticate", "Bearer");
    }

    // --- Tests for malformed Authorization header → 401 ---

    @Test
    @DisplayName("Non-Bearer Authorization header returns 401")
    void nonBearerAuthHeader_returns401() {
        webTestClient.get().uri("/api/user/test")
            .header("Authorization", "Basic dXNlcjpwYXNz")
            .exchange()
            .expectStatus().isUnauthorized()
            .expectHeader().valueEquals("WWW-Authenticate", "Bearer");
    }

    @Test
    @DisplayName("Empty token after Bearer prefix returns 401")
    void emptyBearerToken_returns401() {
        webTestClient.get().uri("/api/user/test")
            .header("Authorization", "Bearer ")
            .exchange()
            .expectStatus().isUnauthorized()
            .expectHeader().valueEquals("WWW-Authenticate", "Bearer");
    }

    // --- Tests for valid token with ROLE_USER on user endpoint → 200 ---

    @Test
    @DisplayName("Valid token with ROLE_USER on USER endpoint returns 200")
    void validUserToken_onUserEndpoint_returns200() {
        Jwt jwt = buildJwt("user-sub-123", List.of("users"));
        when(reactiveJwtDecoder.decode(anyString())).thenReturn(Mono.just(jwt));

        webTestClient.get().uri("/api/user/test")
            .header("Authorization", "Bearer valid-token")
            .exchange()
            .expectStatus().isOk()
            .expectBody(String.class).isEqualTo("user-ok");
    }

    // --- Tests for valid token with ROLE_USER on admin endpoint → 403 ---

    @Test
    @DisplayName("Valid token with ROLE_USER on ADMIN endpoint returns 403")
    void validUserToken_onAdminEndpoint_returns403() {
        Jwt jwt = buildJwt("user-sub-456", List.of("users"));
        when(reactiveJwtDecoder.decode(anyString())).thenReturn(Mono.just(jwt));

        webTestClient.get().uri("/admin/test")
            .header("Authorization", "Bearer valid-token")
            .exchange()
            .expectStatus().isForbidden();
    }

    // --- Tests for valid token with ROLE_ADMIN on user endpoint → 200 (hierarchy) ---

    @Test
    @DisplayName("Valid token with ROLE_ADMIN on USER endpoint returns 200 (role hierarchy)")
    void validAdminToken_onUserEndpoint_returns200() {
        Jwt jwt = buildJwt("admin-sub-789", List.of("admins"));
        when(reactiveJwtDecoder.decode(anyString())).thenReturn(Mono.just(jwt));

        webTestClient.get().uri("/api/user/test")
            .header("Authorization", "Bearer valid-token")
            .exchange()
            .expectStatus().isOk()
            .expectBody(String.class).isEqualTo("user-ok");
    }

    // --- Tests for valid token with ROLE_ADMIN on admin endpoint → 200 ---

    @Test
    @DisplayName("Valid token with ROLE_ADMIN on ADMIN endpoint returns 200")
    void validAdminToken_onAdminEndpoint_returns200() {
        Jwt jwt = buildJwt("admin-sub-101", List.of("admins"));
        when(reactiveJwtDecoder.decode(anyString())).thenReturn(Mono.just(jwt));

        webTestClient.get().uri("/admin/test")
            .header("Authorization", "Bearer valid-token")
            .exchange()
            .expectStatus().isOk()
            .expectBody(String.class).isEqualTo("admin-ok");
    }

    // --- Tests for public endpoint with invalid/missing token → proceeds ---

    @Test
    @DisplayName("No Authorization header on public endpoint returns 200")
    void noAuthHeader_onPublicEndpoint_returns200() {
        webTestClient.get().uri("/public/test")
            .exchange()
            .expectStatus().isOk()
            .expectBody(String.class).isEqualTo("public-ok");
    }

    @Test
    @DisplayName("Invalid token on public endpoint still proceeds (not 401)")
    void invalidToken_onPublicEndpoint_proceeds() {
        when(reactiveJwtDecoder.decode(anyString()))
            .thenReturn(Mono.error(new BadJwtException("invalid token")));

        webTestClient.get().uri("/public/test")
            .header("Authorization", "Bearer bad-token")
            .exchange()
            .expectStatus().isOk()
            .expectBody(String.class).isEqualTo("public-ok");
    }

    // --- Tests for JWKS unreachable → 503 ---

    @Test
    @DisplayName("JWKS unreachable returns 503")
    void jwksUnreachable_returns503() {
        JOSEException joseException = new JOSEException("JWKS endpoint unreachable");
        BadJwtException wrappedException = new BadJwtException("unreachable", joseException);
        when(reactiveJwtDecoder.decode(anyString()))
            .thenReturn(Mono.error(wrappedException));

        webTestClient.get().uri("/api/user/test")
            .header("Authorization", "Bearer some-token")
            .exchange()
            .expectStatus().isEqualTo(503);
    }
}
