// Feature: cognito-access-management, Property 1: Bearer Token Extraction Correctness
// Feature: cognito-access-management, Property 2: Malformed Bearer Header Rejection
// Feature: cognito-access-management, Property 3: Invalid Token Passthrough on Public Endpoints
package com.example.api;

import java.time.Instant;
import java.util.List;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.spring.JqwikSpringSupport;
import reactor.core.publisher.Mono;

/**
 * Property-based integration tests for Bearer token extraction in the security filter chain.
 *
 * Property 1: Bearer Token Extraction Correctness — Validates: Requirements 1.1
 * Property 2: Malformed Bearer Header Rejection — Validates: Requirements 1.3
 * Property 3: Invalid Token Passthrough on Public Endpoints — Validates: Requirements 1.5
 */
@JqwikSpringSupport
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("integration-test")
class BearerTokenExtractionTest {

    @LocalServerPort
    private int port;

    @MockitoBean
    private ReactiveJwtDecoder reactiveJwtDecoder;

    private WebTestClient webTestClient() {
        return WebTestClient.bindToServer()
                .baseUrl("http://localhost:" + port)
                .build();
    }

    // ==================================================================================
    // Property 1: Bearer Token Extraction Correctness
    // Validates: Requirements 1.1
    // ==================================================================================

    /**
     * Property 1: Bearer Token Extraction Correctness
     *
     * For any non-empty token string t (alphanumeric, length 10-100), when sent as
     * "Authorization: Bearer <t>" to a protected endpoint, the token forwarded to the
     * decoder must equal t exactly.
     *
     * Validates: Requirements 1.1
     */
    @Property(tries = 50)
    void bearerTokenExtractedExactly(@ForAll("alphanumericTokens") String token) {
        // Mock the decoder to return a valid JWT for any input — we just want to verify
        // the exact token string that gets passed to decode()
        Jwt jwt = buildValidJwt();
        when(reactiveJwtDecoder.decode(anyString())).thenReturn(Mono.just(jwt));

        webTestClient().get().uri("/api/user/test")
                .header("Authorization", "Bearer " + token)
                .exchange()
                .expectStatus().isOk();

        // Verify the decoder was called with the exact token string
        verify(reactiveJwtDecoder).decode(eq(token));
    }

    // ==================================================================================
    // Property 2: Malformed Bearer Header Rejection
    // Validates: Requirements 1.3
    // ==================================================================================

    /**
     * Property 2: Malformed Bearer Header Rejection
     *
     * For any string that is either:
     * (a) not prefixed with "Bearer " (e.g., "Basic xxx", "bearer xxx" lowercase, "Token xxx")
     * (b) prefixed with "Bearer " but followed by empty/whitespace only
     * the security filter SHALL return HTTP 401 with WWW-Authenticate: Bearer.
     *
     * Validates: Requirements 1.3
     */
    @Property(tries = 50)
    void malformedBearerHeaderReturns401(@ForAll("malformedAuthHeaders") String authHeader) {
        webTestClient().get().uri("/api/user/test")
                .header("Authorization", authHeader)
                .exchange()
                .expectStatus().isUnauthorized()
                .expectHeader().valueEquals("WWW-Authenticate", "Bearer");
    }

    // ==================================================================================
    // Property 3: Invalid Token Passthrough on Public Endpoints
    // Validates: Requirements 1.5
    // ==================================================================================

    /**
     * Property 3: Invalid Token Passthrough on Public Endpoints
     *
     * For any token that fails validation (decoder throws BadJwtException), requests
     * to a public endpoint should still proceed (HTTP 200) — the invalid token is
     * ignored and no authenticated principal is set.
     *
     * Validates: Requirements 1.5
     */
    @Property(tries = 50)
    void invalidTokenOnPublicEndpointProceeds(@ForAll("alphanumericTokens") String token) {
        when(reactiveJwtDecoder.decode(anyString()))
                .thenReturn(Mono.error(new BadJwtException("invalid token for testing")));

        webTestClient().get().uri("/public/test")
                .header("Authorization", "Bearer " + token)
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("public-ok");
    }

    // ==================================================================================
    // Arbitraries (generators)
    // ==================================================================================

    /**
     * Generates alphanumeric token strings of length 10-100.
     */
    @Provide
    Arbitrary<String> alphanumericTokens() {
        return Arbitraries.strings()
                .alpha()
                .numeric()
                .ofMinLength(10)
                .ofMaxLength(100);
    }

    /**
     * Generates malformed Authorization header values that are either:
     * - Not prefixed with "Bearer " (any case) — different auth schemes
     * - Prefixed with "Bearer " but followed by empty/whitespace-only value
     *
     * Note: Spring Security's ServerBearerTokenAuthenticationConverter is case-insensitive
     * for the "Bearer" prefix, so "bearer xxx" with a valid token IS extracted successfully.
     * Malformed means either a completely different scheme or an invalid/empty token value.
     */
    @Provide
    Arbitrary<String> malformedAuthHeaders() {
        // Case (a): Non-Bearer prefixes (don't start with "bearer" in any case)
        Arbitrary<String> nonBearerPrefixes = Arbitraries.oneOf(
                // Basic auth prefix
                Arbitraries.strings().alpha().ofMinLength(5).ofMaxLength(20)
                        .map(s -> "Basic " + s),
                // "Token" prefix
                Arbitraries.strings().alpha().ofMinLength(5).ofMaxLength(20)
                        .map(s -> "Token " + s),
                // "Digest" prefix
                Arbitraries.strings().alpha().ofMinLength(5).ofMaxLength(20)
                        .map(s -> "Digest " + s),
                // Random alphanumeric scheme that doesn't start with "bearer"
                Arbitraries.strings().alpha().ofMinLength(3).ofMaxLength(10)
                        .filter(s -> !s.toLowerCase().startsWith("bearer"))
                        .map(s -> s + " somevalue")
        );

        // Case (b): "Bearer " followed by empty/whitespace-only (invalid token value)
        Arbitrary<String> bearerWithEmptyValue = Arbitraries.oneOf(
                Arbitraries.just("Bearer "),
                Arbitraries.just("Bearer  "),
                Arbitraries.just("Bearer   "),
                Arbitraries.just("Bearer \t")
        );

        return Arbitraries.oneOf(nonBearerPrefixes, bearerWithEmptyValue);
    }

    // ==================================================================================
    // Helper methods
    // ==================================================================================

    private Jwt buildValidJwt() {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plusSeconds(3600);
        return Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .header("kid", "test-kid")
                .claim("sub", "test-sub-123")
                .claim("cognito:groups", List.of("users"))
                .claim("client_id", "abc123clientid")
                .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXXXXXXX")
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .build();
    }
}
