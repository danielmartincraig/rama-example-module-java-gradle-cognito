// Feature: cognito-access-management, Property 5: Claims Round-Trip Correctness
package com.example.api;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;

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

/**
 * Foundation test class for Claims Round-Trip Correctness (Property 5).
 * Uses a test RSA key pair to sign JWTs with arbitrary claims and verifies
 * they can be decoded with all claims preserved.
 *
 * Validates: Requirements 8.1
 */
class ClaimsRoundTripTest {

    private static final KeyPair RSA_KEY_PAIR;
    private static final RSAPublicKey RSA_PUBLIC_KEY;
    private static final RSAPrivateKey RSA_PRIVATE_KEY;

    /** Standard JWT claims to exclude from random key generation to avoid type conflicts. */
    private static final Set<String> STANDARD_CLAIMS = Set.of(
            "iss", "exp", "iat", "nbf", "jti", "sub", "aud");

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

    /**
     * Signs a JWT with the given claims using the test RSA private key.
     */
    static SignedJWT signJwt(Map<String, Object> claims) throws JOSEException {
        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder();
        for (Map.Entry<String, Object> entry : claims.entrySet()) {
            claimsBuilder.claim(entry.getKey(), entry.getValue());
        }

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID("test-kid")
            .build();

        SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
        signedJWT.sign(new RSASSASigner(RSA_PRIVATE_KEY));
        return signedJWT;
    }

    /**
     * Builds a NimbusReactiveJwtDecoder backed by the test RSA public key.
     */
    static NimbusReactiveJwtDecoder buildDecoder() {
        return NimbusReactiveJwtDecoder.withPublicKey(RSA_PUBLIC_KEY).build();
    }

    @Test
    @DisplayName("A signed JWT can be decoded and claims are accessible")
    void signedJwt_canBeDecoded_andClaimsAreAccessible() throws JOSEException {
        // Arrange: create a JWT with known claims
        Date now = new Date();
        Date expiry = new Date(now.getTime() + 3600_000); // 1 hour from now

        Map<String, Object> claims = Map.of(
            "sub", "test-user-123",
            "iss", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool",
            "iat", now,
            "exp", expiry,
            "client_id", "test-client-id"
        );

        SignedJWT signedJWT = signJwt(claims);
        NimbusReactiveJwtDecoder decoder = buildDecoder();

        // Act: decode the signed JWT
        Jwt jwt = decoder.decode(signedJWT.serialize()).block();

        // Assert: claims are preserved
        assertThat(jwt).isNotNull();
        assertThat(jwt.getSubject()).isEqualTo("test-user-123");
        assertThat(jwt.getClaimAsString("client_id")).isEqualTo("test-client-id");
        assertThat(jwt.getIssuer().toString())
            .isEqualTo("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool");
        assertThat(jwt.getExpiresAt()).isNotNull();
        assertThat(jwt.getIssuedAt()).isNotNull();
    }

    /**
     * Property 5: Claims Round-Trip Correctness
     *
     * For any well-formed JWT payload containing arbitrary custom claims (string keys/values)
     * plus standard claims with proper types, signing and decoding SHALL preserve all claim
     * names, values, and types. Decoding the same token twice SHALL produce identical results.
     *
     * Validates: Requirements 8.1
     */
    @Property
    void claimsArePreservedAfterSignAndDecode(
            @ForAll("jwtClaimMaps") Map<String, Object> allClaims) throws JOSEException {

        // Sign the JWT with the generated claims
        SignedJWT signedJWT = signJwt(allClaims);
        String tokenString = signedJWT.serialize();

        NimbusReactiveJwtDecoder decoder = buildDecoder();

        // First decode
        Jwt jwt1 = decoder.decode(tokenString).block();
        assertThat(jwt1).isNotNull();

        // Assert all custom claims are present with same values
        for (Map.Entry<String, Object> entry : allClaims.entrySet()) {
            String key = entry.getKey();
            Object originalValue = entry.getValue();

            if (STANDARD_CLAIMS.contains(key)) {
                // Standard claims are parsed into specific types by the decoder
                switch (key) {
                    case "sub":
                        assertThat(jwt1.getSubject()).isEqualTo(originalValue);
                        break;
                    case "iss":
                        assertThat(jwt1.getIssuer().toString()).isEqualTo(originalValue);
                        break;
                    case "exp":
                        assertThat(jwt1.getExpiresAt()).isNotNull();
                        // Verify the epoch second matches (Date -> Instant conversion)
                        long expectedExpEpoch = ((Date) originalValue).toInstant().getEpochSecond();
                        assertThat(jwt1.getExpiresAt().getEpochSecond()).isEqualTo(expectedExpEpoch);
                        break;
                    case "iat":
                        assertThat(jwt1.getIssuedAt()).isNotNull();
                        long expectedIatEpoch = ((Date) originalValue).toInstant().getEpochSecond();
                        assertThat(jwt1.getIssuedAt().getEpochSecond()).isEqualTo(expectedIatEpoch);
                        break;
                    default:
                        break;
                }
            } else {
                // Custom claims should be preserved as-is (string values)
                assertThat(jwt1.getClaimAsString(key))
                        .as("Custom claim '%s' should be preserved", key)
                        .isEqualTo(originalValue);
            }
        }

        // Second decode of the same token string — idempotence check
        Jwt jwt2 = decoder.decode(tokenString).block();
        assertThat(jwt2).isNotNull();

        // Assert both decoded results have identical claims
        assertThat(jwt2.getClaims())
                .as("Two decodes of the same token must produce identical claims")
                .isEqualTo(jwt1.getClaims());
    }

    // --- Arbitraries ---

    @Provide
    Arbitrary<Map<String, Object>> jwtClaimMaps() {
        // Generate custom claim keys: alphanumeric, 3-20 chars, excluding standard claims
        Arbitrary<String> customKeys = Arbitraries.strings()
                .alpha()
                .numeric()
                .ofMinLength(3)
                .ofMaxLength(20)
                .filter(k -> !STANDARD_CLAIMS.contains(k.toLowerCase()));

        // Generate custom claim values: alphanumeric, 1-50 chars
        Arbitrary<String> customValues = Arbitraries.strings()
                .alpha()
                .numeric()
                .ofMinLength(1)
                .ofMaxLength(50);

        // Generate random custom claims map (0-5 entries)
        Arbitrary<Map<String, String>> customClaims = Arbitraries.maps(customKeys, customValues)
                .ofMinSize(0)
                .ofMaxSize(5);

        // Generate sub claim (random alphanumeric string)
        Arbitrary<String> subValues = Arbitraries.strings()
                .alpha()
                .numeric()
                .ofMinLength(3)
                .ofMaxLength(30);

        // Generate iat (past date: 1-60 minutes ago)
        Arbitrary<Date> iatValues = Arbitraries.longs()
                .between(1, 60)
                .map(minutesAgo -> Date.from(
                        Instant.now().minusSeconds(minutesAgo * 60)));

        // Generate exp (future date: 1-60 minutes from now)
        Arbitrary<Date> expValues = Arbitraries.longs()
                .between(1, 60)
                .map(minutesAhead -> Date.from(
                        Instant.now().plusSeconds(minutesAhead * 60)));

        // Combine all parts into a single claims map
        return Combinators.combine(customClaims, subValues, iatValues, expValues)
                .as((custom, sub, iat, exp) -> {
                    Map<String, Object> claims = new HashMap<>(custom);
                    claims.put("sub", sub);
                    claims.put("iss", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool");
                    claims.put("exp", exp);
                    claims.put("iat", iat);
                    return claims;
                });
    }
}
