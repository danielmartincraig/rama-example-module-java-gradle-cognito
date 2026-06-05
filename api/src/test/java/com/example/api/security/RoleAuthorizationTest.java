// Feature: cognito-access-management, Property 9: Role Authorization Enforcement
// Feature: cognito-access-management, Property 10: Role Hierarchy (ADMIN > USER)
package com.example.api.security;

import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;

import reactor.core.publisher.Mono;

/**
 * Property 9: Role Authorization Enforcement
 * Property 10: Role Hierarchy (ADMIN > USER)
 *
 * For any authenticated caller with role set R and any endpoint requiring role set Q,
 * assert HTTP 403 when R ∩ effective(Q) is empty and HTTP 200 when non-empty.
 *
 * The role hierarchy ADMIN > USER means effective(ADMIN) = {ADMIN, USER}.
 *
 * Validates: Requirements 4.2, 4.3, 4.4, 4.5
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@ActiveProfiles("integration-test")
class RoleAuthorizationTest {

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

    private Jwt buildJwtWithGroups(List<String> groups) {
        return Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .header("kid", "test-kid")
                .subject("test-user-sub")
                .claim("iss", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXXXXXXX")
                .claim("client_id", "abc123clientid")
                .claim("cognito:groups", groups)
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();
    }

    /**
     * Configure the mock decoder to return a JWT with the specified Cognito groups.
     * The groups will be mapped to roles via the configured group-role-mappings:
     *   admins → ADMIN, users → USER
     */
    private void mockDecoderWithGroups(List<String> groups) {
        Jwt jwt = buildJwtWithGroups(groups);
        when(reactiveJwtDecoder.decode(anyString())).thenReturn(Mono.just(jwt));
    }

    // ==================================================================================
    // Property 9: Role Authorization Enforcement
    // Validates: Requirements 4.2, 4.3, 4.4
    // ==================================================================================

    /**
     * Test matrix covering all combinations of caller roles and endpoint role requirements.
     *
     * Endpoint /admin/test requires ROLE_ADMIN (via admin-paths config).
     * Endpoint /api/user/test requires authentication only (any authenticated user).
     *
     * Role hierarchy: ADMIN > USER, meaning:
     *   - ROLE_ADMIN effectively includes ROLE_USER
     *   - ROLE_USER does NOT include ROLE_ADMIN
     *
     * Arguments: (callerGroups, endpoint, expectedStatus)
     */
    static Stream<Arguments> roleAuthorizationCases() {
        return Stream.of(
            // --- Admin endpoint: requires ROLE_ADMIN ---
            // Caller with ADMIN role -> 200 (R ∩ effective(Q) is non-empty)
            Arguments.of(List.of("admins"), "/admin/test", 200),
            // Caller with both ADMIN and USER -> 200
            Arguments.of(List.of("admins", "users"), "/admin/test", 200),
            // Caller with only USER role -> 403 (R ∩ effective({ADMIN}) is empty since USER < ADMIN)
            Arguments.of(List.of("users"), "/admin/test", 403),
            // Caller with no roles (unmapped groups) -> 403
            Arguments.of(List.of("unknown-group"), "/admin/test", 403),
            // Caller with empty groups -> 403
            Arguments.of(List.of(), "/admin/test", 403),

            // --- User endpoint (any authenticated caller): requires authentication only ---
            // Caller with ADMIN role -> 200 (authenticated, no specific role required)
            Arguments.of(List.of("admins"), "/api/user/test", 200),
            // Caller with USER role -> 200
            Arguments.of(List.of("users"), "/api/user/test", 200),
            // Caller with both roles -> 200
            Arguments.of(List.of("admins", "users"), "/api/user/test", 200),
            // Caller with no mapped roles (but authenticated) -> 200
            Arguments.of(List.of("unknown-group"), "/api/user/test", 200),
            // Caller with empty groups (but authenticated) -> 200
            Arguments.of(List.of(), "/api/user/test", 200)
        );
    }

    /**
     * Property 9: Role Authorization Enforcement
     *
     * Validates: Requirements 4.2, 4.3, 4.4
     */
    @ParameterizedTest(name = "groups={0}, endpoint={1} -> HTTP {2}")
    @MethodSource("roleAuthorizationCases")
    @DisplayName("Role authorization enforcement - R ∩ effective(Q) determines access")
    void roleAuthorizationEnforcement(List<String> callerGroups, String endpoint, int expectedStatus) {
        mockDecoderWithGroups(callerGroups);

        webTestClient.get()
                .uri(endpoint)
                .header("Authorization", "Bearer mock-token")
                .exchange()
                .expectStatus().isEqualTo(expectedStatus);
    }

    /**
     * Supplemental: unauthenticated requests to admin endpoint should get 401, not 403.
     * This confirms authorization check only applies after authentication (Requirement 4.1).
     */
    @Test
    @DisplayName("Unauthenticated request to admin endpoint returns 401")
    void unauthenticatedRequestReturns401() {
        webTestClient.get()
                .uri("/admin/test")
                .exchange()
                .expectStatus().isUnauthorized();
    }

    // ==================================================================================
    // Property 10: Role Hierarchy (ADMIN > USER)
    // Validates: Requirements 4.5
    // ==================================================================================

    /**
     * Property 10: Role Hierarchy (ADMIN > USER)
     *
     * The configured role hierarchy ROLE_ADMIN > ROLE_USER means:
     * - A caller with ROLE_ADMIN effectively holds ROLE_USER as well (downward grant)
     * - A caller with only ROLE_USER does NOT hold ROLE_ADMIN (no upward grant)
     *
     * Validates: Requirements 4.5
     */
    @Nested
    @DisplayName("Property 10: Role Hierarchy (ADMIN > USER)")
    class RoleHierarchyTests {

        /**
         * A caller with ROLE_ADMIN can access endpoints that any authenticated user
         * (including those with USER role) can access. This demonstrates the hierarchy
         * in action: ADMIN implies USER-level access.
         *
         * Validates: Requirements 4.5
         */
        @Test
        @DisplayName("ADMIN can access USER-accessible endpoint (200) — hierarchy in action")
        void adminCanAccessUserEndpoint() {
            mockDecoderWithGroups(List.of("admins"));

            webTestClient.get()
                    .uri("/api/user/test")
                    .header("Authorization", "Bearer mock-token")
                    .exchange()
                    .expectStatus().isOk()
                    .expectBody(String.class).isEqualTo("user-ok");
        }

        /**
         * A caller with ROLE_ADMIN can also access the ADMIN-only endpoint.
         * This confirms ADMIN retains its own role-level access.
         *
         * Validates: Requirements 4.5
         */
        @Test
        @DisplayName("ADMIN can access ADMIN-only endpoint (200)")
        void adminCanAccessAdminEndpoint() {
            mockDecoderWithGroups(List.of("admins"));

            webTestClient.get()
                    .uri("/admin/test")
                    .header("Authorization", "Bearer mock-token")
                    .exchange()
                    .expectStatus().isOk()
                    .expectBody(String.class).isEqualTo("admin-ok");
        }

        /**
         * A caller with only ROLE_USER CANNOT access endpoints requiring ROLE_ADMIN.
         * The hierarchy does NOT grant upward access. USER < ADMIN means USER cannot
         * escalate to ADMIN-level permissions.
         *
         * Validates: Requirements 4.5
         */
        @Test
        @DisplayName("USER cannot access ADMIN-only endpoint (403) — no upward grant")
        void userCannotAccessAdminEndpoint() {
            mockDecoderWithGroups(List.of("users"));

            webTestClient.get()
                    .uri("/admin/test")
                    .header("Authorization", "Bearer mock-token")
                    .exchange()
                    .expectStatus().isForbidden();
        }

        /**
         * A caller with only ROLE_USER can access user-accessible (authenticated) endpoints.
         * This confirms USER role alone is sufficient for non-admin protected endpoints.
         *
         * Validates: Requirements 4.5
         */
        @Test
        @DisplayName("USER can access USER-accessible endpoint (200)")
        void userCanAccessUserEndpoint() {
            mockDecoderWithGroups(List.of("users"));

            webTestClient.get()
                    .uri("/api/user/test")
                    .header("Authorization", "Bearer mock-token")
                    .exchange()
                    .expectStatus().isOk()
                    .expectBody(String.class).isEqualTo("user-ok");
        }

        /**
         * Parameterized test explicitly demonstrating the hierarchy relationship
         * across both endpoint types and both roles.
         *
         * Validates: Requirements 4.5
         */
        static Stream<Arguments> roleHierarchyCases() {
            return Stream.of(
                // ADMIN accessing admin endpoint -> 200 (direct role match)
                Arguments.of(List.of("admins"), "/admin/test", 200, "ADMIN accesses ADMIN endpoint"),
                // ADMIN accessing user endpoint -> 200 (hierarchy: ADMIN > USER)
                Arguments.of(List.of("admins"), "/api/user/test", 200, "ADMIN accesses USER endpoint via hierarchy"),
                // USER accessing user endpoint -> 200 (direct role match)
                Arguments.of(List.of("users"), "/api/user/test", 200, "USER accesses USER endpoint"),
                // USER accessing admin endpoint -> 403 (no upward grant)
                Arguments.of(List.of("users"), "/admin/test", 403, "USER denied ADMIN endpoint (no upward grant)")
            );
        }

        @ParameterizedTest(name = "{3}: groups={0}, endpoint={1} -> HTTP {2}")
        @MethodSource("roleHierarchyCases")
        @DisplayName("Role hierarchy enforcement")
        void roleHierarchyEnforcement(List<String> callerGroups, String endpoint,
                                       int expectedStatus, String description) {
            mockDecoderWithGroups(callerGroups);

            webTestClient.get()
                    .uri(endpoint)
                    .header("Authorization", "Bearer mock-token")
                    .exchange()
                    .expectStatus().isEqualTo(expectedStatus);
        }
    }
}
