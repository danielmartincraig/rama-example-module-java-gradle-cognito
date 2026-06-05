// Feature: cognito-access-management, Property 6: Malformed Segment Error Identification
package com.example.api;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.spring.JqwikSpringSupport;

/**
 * Property-based tests for malformed JWT segment error identification.
 *
 * Property 6: Malformed Segment Error Identification
 * Validates: Requirements 8.2
 *
 * For any JWT where one segment is replaced with invalid base64url,
 * the Token_Validator SHALL return a parse error, and the security
 * filter SHALL return HTTP 401.
 */
@JqwikSpringSupport
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("integration-test")
class MalformedJwtTest {

    private static final KeyPair RSA_KEY_PAIR;
    private static final RSAPublicKey RSA_PUBLIC_KEY;
    private static final RSAPrivateKey RSA_PRIVATE_KEY;

    static {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            RSA_KEY_PAIR = generator.generateKeyPair();
            RSA_PUBLIC_KEY = (RSAPublicKey) RSA_KEY_PAIR.getPublic();
            RSA_PRIVATE_KEY = (RSAPrivateKey) RSA_KEY_PAIR.getPrivate();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Failed to generate RSA key pair for tests", e);
        }
    }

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
    // Property 6: Malformed Segment Error Identification — Decoder Rejects Malformed JWT
    // Validates: Requirements 8.2
    // ==================================================================================

    /**
     * Property 6 (parsing): For any JWT where one of the three segments is replaced
     * with an invalid base64url string, the NimbusReactiveJwtDecoder SHALL fail to
     * decode (throw a JwtException).
     *
     * Validates: Requirements 8.2
     */
    @Property(tries = 50)
    void malformedSegmentCausesDecodeFailure(
            @ForAll("malformedJwtStrings") MalformedJwt malformedJwt) {

        NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder
                .withPublicKey(RSA_PUBLIC_KEY).build();

        assertThatThrownBy(() -> decoder.decode(malformedJwt.tokenString()).block())
                .isInstanceOf(JwtException.class);
    }

    /**
     * Property 6 (HTTP layer): For any JWT where one of the three segments is replaced
     * with an invalid base64url string, the security filter SHALL return HTTP 401 with
     * a WWW-Authenticate: Bearer response header.
     *
     * Validates: Requirements 8.2
     */
    @Property(tries = 50)
    void malformedSegmentReturns401WithWwwAuthenticate(
            @ForAll("malformedJwtStrings") MalformedJwt malformedJwt) {

        // Use the real filter chain — the mocked decoder doesn't matter here because
        // we're sending a truly malformed token string that Spring Security's
        // BearerTokenAuthenticationFilter will attempt to process. However, since we
        // have a @MockitoBean for ReactiveJwtDecoder, we need to configure it to
        // throw when it encounters the malformed token.
        org.mockito.Mockito.when(reactiveJwtDecoder.decode(org.mockito.ArgumentMatchers.anyString()))
                .thenReturn(reactor.core.publisher.Mono.error(
                        new org.springframework.security.oauth2.jwt.BadJwtException(
                                "Malformed JWT: invalid " + malformedJwt.corruptedSegment() + " segment")));

        webTestClient().get().uri("/api/user/test")
                .header("Authorization", "Bearer " + malformedJwt.tokenString())
                .exchange()
                .expectStatus().isUnauthorized()
                .expectHeader().valueEquals("WWW-Authenticate", "Bearer");
    }

    // ==================================================================================
    // Arbitraries (generators)
    // ==================================================================================

    /**
     * Generates malformed JWT strings by taking a valid JWT and replacing one of its
     * three segments (header, payload, or signature) with invalid base64url content.
     */
    @Provide
    Arbitrary<MalformedJwt> malformedJwtStrings() {
        // Which segment to corrupt: 0=header, 1=payload, 2=signature
        Arbitrary<Integer> segmentIndex = Arbitraries.integers().between(0, 2);

        // Invalid base64url strings — characters not in the base64url alphabet
        Arbitrary<String> invalidBase64url = Arbitraries.oneOf(
                // Contains characters invalid for base64url (!, @, #, $, etc.)
                Arbitraries.strings()
                        .withCharRange('!', '/')  // ASCII 33-47: special chars
                        .ofMinLength(5)
                        .ofMaxLength(20),
                // Explicit known-bad patterns
                Arbitraries.of("!!!invalid!!!", "@#$%^&*()", "not~valid~base64",
                        "abc===invalid", "++//not-url-safe")
        );

        return Combinators.combine(segmentIndex, invalidBase64url)
                .as((segIdx, invalidSegment) -> {
                    String validJwt = generateValidJwtString();
                    String[] parts = validJwt.split("\\.");
                    assertThat(parts).hasSize(3);

                    // Replace the chosen segment with invalid content
                    parts[segIdx] = invalidSegment;
                    String corruptedToken = parts[0] + "." + parts[1] + "." + parts[2];

                    String segmentName = switch (segIdx) {
                        case 0 -> "header";
                        case 1 -> "payload";
                        case 2 -> "signature";
                        default -> "unknown";
                    };

                    return new MalformedJwt(corruptedToken, segmentName, segIdx);
                });
    }

    // ==================================================================================
    // Helper methods and records
    // ==================================================================================

    /**
     * Record representing a JWT with one corrupted segment.
     */
    record MalformedJwt(String tokenString, String corruptedSegment, int segmentIndex) {}

    /**
     * Generates a valid signed JWT string using the test RSA key pair.
     */
    private static String generateValidJwtString() {
        try {
            Date now = new Date();
            Date expiry = new Date(now.getTime() + 3600_000);

            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject("test-user-property6")
                    .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool")
                    .issueTime(now)
                    .expirationTime(expiry)
                    .claim("client_id", "test-client-id")
                    .claim("cognito:groups", java.util.List.of("users"))
                    .build();

            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID("test-kid")
                    .build();

            SignedJWT signedJWT = new SignedJWT(header, claimsSet);
            signedJWT.sign(new RSASSASigner(RSA_PRIVATE_KEY));
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new RuntimeException("Failed to generate valid JWT for test", e);
        }
    }
}
