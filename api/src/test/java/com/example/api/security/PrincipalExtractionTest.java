// Feature: cognito-access-management, Property 8: Principal Sub Extraction
package com.example.api.security;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import com.example.api.config.CognitoProperties;
import com.example.api.security.CognitoJwtAuthenticationConverter;
import com.example.api.security.GroupRoleMapper;
import com.example.api.security.SecurityEventLogger;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;

/**
 * Property-based test for principal sub extraction.
 *
 * Validates: Requirements 3.1
 */
class PrincipalExtractionTest {

    /**
     * Property 8: Principal Sub Extraction
     *
     * For any valid JWT containing a sub claim with value s,
     * assert the resulting JwtAuthenticationToken.getName() equals s.
     *
     * Validates: Requirements 3.1
     */
    @Property
    void principalNameEqualsSubClaim(@ForAll("nonBlankSubs") String sub) {
        // Build a mock Jwt with the generated sub
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .subject(sub)
                .claim("iss", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        // Create a CognitoJwtAuthenticationConverter with a real GroupRoleMapper (empty mapping)
        CognitoProperties props = new CognitoProperties(
                "us-east-1",
                "us-east-1_TestPool",
                List.of("test-client-id"),
                Map.of(),
                new CognitoProperties.JwksCache(60)
        );
        GroupRoleMapper groupRoleMapper = new GroupRoleMapper(props);
        SecurityEventLogger logger = new SecurityEventLogger();
        CognitoJwtAuthenticationConverter converter =
                new CognitoJwtAuthenticationConverter(groupRoleMapper, logger);

        // Convert and verify
        AbstractAuthenticationToken token = converter.convert(jwt).block();

        assert token != null : "Converter returned null";
        assert token instanceof JwtAuthenticationToken :
                "Expected JwtAuthenticationToken but got " + token.getClass().getSimpleName();
        assert sub.equals(token.getName()) :
                "Expected getName() to be '" + sub + "' but got '" + token.getName() + "'";
    }

    // --- Arbitraries ---

    @Provide
    Arbitrary<String> nonBlankSubs() {
        return Arbitraries.strings()
                .all()
                .ofMinLength(1)
                .ofMaxLength(128)
                .filter(s -> !s.isBlank());
    }
}
