// Feature: cognito-access-management, Property 12: JWKS Cache Miss Triggers Re-fetch
package com.example.api.security;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

/**
 * Property-based test verifying that a cache miss (unknown kid) triggers a
 * re-fetch of the JWKS endpoint.
 *
 * Validates: Requirements 6.2, 6.3, 6.4
 */
class JwksCacheTest {

    /**
     * Property 12: JWKS Cache Miss Triggers Re-fetch
     *
     * For any token with a kid not in the current cache, verify a network request
     * is made to the JWKS endpoint before the final accept/reject decision.
     *
     * Strategy:
     * 1. Generate two RSA key pairs with distinct kids
     * 2. Start a mock server initially serving only kid1
     * 3. Build a decoder, decode a token with kid1 → populates cache
     * 4. Record the request count after initial fetch
     * 5. Switch the server to serve both keys (simulating key rotation)
     * 6. Decode a token with kid2 (unknown kid) → must trigger re-fetch
     * 7. Assert the request count increased
     *
     * Validates: Requirements 6.2, 6.3, 6.4
     */
    @Property(tries = 10)
    void cacheMissTriggersRefetchForUnknownKid(
            @ForAll("validSubjects") String subject) throws Exception {

        // Generate fresh keys and kids per try
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair keyPair1 = keyGen.generateKeyPair();
        KeyPair keyPair2 = keyGen.generateKeyPair();

        String kid1 = "kid-primary-" + UUID.randomUUID().toString().substring(0, 8);
        String kid2 = "kid-rotated-" + UUID.randomUUID().toString().substring(0, 8);

        AtomicInteger requestCount = new AtomicInteger(0);
        AtomicBoolean serveSecondKey = new AtomicBoolean(false);

        MockWebServer mockServer = new MockWebServer();

        mockServer.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                requestCount.incrementAndGet();
                String jwksJson;
                if (serveSecondKey.get()) {
                    jwksJson = buildJwksJson(keyPair1, kid1, keyPair2, kid2);
                } else {
                    jwksJson = buildSingleKeyJwksJson(keyPair1, kid1);
                }
                return new MockResponse()
                        .setResponseCode(200)
                        .setHeader("Content-Type", "application/json")
                        .setBody(jwksJson);
            }
        });

        mockServer.start();

        try {
            String jwksUri = mockServer.url("/.well-known/jwks.json").toString();

            // Build a decoder pointing at our mock JWKS endpoint
            NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder
                    .withJwkSetUri(jwksUri)
                    .build();

            // Step 1: Decode a token signed with kid1 — this triggers the initial JWKS fetch
            String token1 = buildSignedJwt(subject, kid1, keyPair1);
            decoder.decode(token1).block();
            int countAfterFirstDecode = requestCount.get();

            // The initial decode must have fetched from the JWKS endpoint at least once
            assertThat(countAfterFirstDecode)
                    .as("Initial decode should trigger at least one JWKS fetch")
                    .isGreaterThanOrEqualTo(1);

            // Step 2: Simulate key rotation — server now also provides kid2
            serveSecondKey.set(true);

            // Step 3: Decode a token signed with kid2 (unknown kid — cache miss)
            String token2 = buildSignedJwt(subject + "-alt", kid2, keyPair2);
            decoder.decode(token2).block();
            int countAfterSecondDecode = requestCount.get();

            // A cache miss for kid2 should have triggered at least one additional JWKS fetch
            assertThat(countAfterSecondDecode)
                    .as("Cache miss for unknown kid '%s' should trigger additional JWKS fetch", kid2)
                    .isGreaterThan(countAfterFirstDecode);
        } finally {
            mockServer.shutdown();
        }
    }

    // --- Arbitraries ---

    @Provide
    Arbitrary<String> validSubjects() {
        return Arbitraries.strings()
                .alpha()
                .ofMinLength(3)
                .ofMaxLength(36);
    }

    // --- Helpers ---

    private String buildSignedJwt(String subject, String kid, KeyPair keyPair) throws Exception {
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(kid)
                .type(JOSEObjectType.JWT)
                .build();

        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool")
                .audience("test-client-id")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(3600)))
                .claim("client_id", "test-client-id")
                .build();

        SignedJWT signedJwt = new SignedJWT(header, claims);
        signedJwt.sign(new RSASSASigner(privateKey));

        return signedJwt.serialize();
    }

    private static String buildSingleKeyJwksJson(KeyPair kp, String kid) {
        RSAPublicKey pub = (RSAPublicKey) kp.getPublic();

        RSAKey jwk = new RSAKey.Builder(pub)
                .keyID(kid)
                .algorithm(JWSAlgorithm.RS256)
                .build();

        return "{\"keys\":[" + jwk.toJSONString() + "]}";
    }

    private static String buildJwksJson(KeyPair kp1, String kid1, KeyPair kp2, String kid2) {
        RSAPublicKey pub1 = (RSAPublicKey) kp1.getPublic();
        RSAPublicKey pub2 = (RSAPublicKey) kp2.getPublic();

        RSAKey jwk1 = new RSAKey.Builder(pub1)
                .keyID(kid1)
                .algorithm(JWSAlgorithm.RS256)
                .build();

        RSAKey jwk2 = new RSAKey.Builder(pub2)
                .keyID(kid2)
                .algorithm(JWSAlgorithm.RS256)
                .build();

        return "{\"keys\":[" + jwk1.toJSONString() + "," + jwk2.toJSONString() + "]}";
    }
}
