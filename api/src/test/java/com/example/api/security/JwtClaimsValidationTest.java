// Feature: cognito-access-management, Property 4: JWT Claims Validation Correctness
package com.example.api.security;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import com.example.api.security.CognitoAudienceValidator;
import com.example.api.security.SubClaimValidator;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;

/**
 * Property-based tests for CognitoAudienceValidator and SubClaimValidator.
 *
 * Validates: Requirements 2.2, 2.3, 2.4, 2.5, 2.6, 2.7
 */
class JwtClaimsValidationTest {

    private static final List<String> ALLOWED_CLIENT_IDS = List.of("allowed-client-1", "allowed-client-2", "allowed-client-3");

    // --- Property 1: CognitoAudienceValidator rejects when neither client_id nor aud matches ---

    /**
     * For any JWT where neither client_id nor aud matches an allowed client ID,
     * the CognitoAudienceValidator SHALL return failure.
     *
     * Validates: Requirements 2.6
     */
    @Property
    void audienceValidatorRejectsWhenNoMatch(
            @ForAll("nonMatchingClientId") String clientId,
            @ForAll("nonMatchingAudiences") List<String> audiences) {

        CognitoAudienceValidator validator = new CognitoAudienceValidator(ALLOWED_CLIENT_IDS);

        Jwt jwt = buildJwtWithAudience(clientId, audiences);

        OAuth2TokenValidatorResult result = validator.validate(jwt);

        assert result.hasErrors() :
                "Expected failure for non-matching client_id='" + clientId + "' and audiences=" + audiences;
    }

    /**
     * For any JWT where client_id matches an allowed client ID,
     * the CognitoAudienceValidator SHALL return success.
     *
     * Validates: Requirements 2.6
     */
    @Property
    void audienceValidatorSucceedsWhenClientIdMatches(
            @ForAll("matchingClientId") String clientId,
            @ForAll("nonMatchingAudiences") List<String> audiences) {

        CognitoAudienceValidator validator = new CognitoAudienceValidator(ALLOWED_CLIENT_IDS);

        Jwt jwt = buildJwtWithAudience(clientId, audiences);

        OAuth2TokenValidatorResult result = validator.validate(jwt);

        assert !result.hasErrors() :
                "Expected success for matching client_id='" + clientId + "' but got errors: " + result.getErrors();
    }

    /**
     * For any JWT where aud contains a matching allowed client ID,
     * the CognitoAudienceValidator SHALL return success.
     *
     * Validates: Requirements 2.6
     */
    @Property
    void audienceValidatorSucceedsWhenAudMatches(
            @ForAll("nonMatchingClientId") String clientId,
            @ForAll("matchingAudiences") List<String> audiences) {

        CognitoAudienceValidator validator = new CognitoAudienceValidator(ALLOWED_CLIENT_IDS);

        Jwt jwt = buildJwtWithAudience(clientId, audiences);

        OAuth2TokenValidatorResult result = validator.validate(jwt);

        assert !result.hasErrors() :
                "Expected success for matching audience=" + audiences + " but got errors: " + result.getErrors();
    }

    // --- Property 2: SubClaimValidator rejects null or blank sub ---

    /**
     * For any JWT where sub is null or blank, SubClaimValidator SHALL return failure.
     *
     * Validates: Requirements 2.7
     */
    @Property
    void subValidatorRejectsNullOrBlankSub(@ForAll("blankOrNullSub") String sub) {

        SubClaimValidator validator = new SubClaimValidator();

        Jwt jwt = buildJwtWithSub(sub);

        OAuth2TokenValidatorResult result = validator.validate(jwt);

        assert result.hasErrors() :
                "Expected failure for blank/null sub='" + sub + "'";
    }

    /**
     * For any JWT where sub is present and non-blank, SubClaimValidator SHALL return success.
     *
     * Validates: Requirements 2.7
     */
    @Property
    void subValidatorSucceedsWhenSubPresent(@ForAll("validSub") String sub) {

        SubClaimValidator validator = new SubClaimValidator();

        Jwt jwt = buildJwtWithSub(sub);

        OAuth2TokenValidatorResult result = validator.validate(jwt);

        assert !result.hasErrors() :
                "Expected success for valid sub='" + sub + "' but got errors: " + result.getErrors();
    }

    // --- Property 3: Combined - when all validators pass, all return success ---

    /**
     * For a JWT that passes all validators (matching audience, present sub),
     * assert all validators return success.
     *
     * Validates: Requirements 2.2, 2.3, 2.4, 2.5, 2.6, 2.7
     */
    @Property
    void allValidatorsSucceedForFullyValidToken(
            @ForAll("matchingClientId") String clientId,
            @ForAll("validSub") String sub) {

        CognitoAudienceValidator audienceValidator = new CognitoAudienceValidator(ALLOWED_CLIENT_IDS);
        SubClaimValidator subValidator = new SubClaimValidator();

        Jwt jwt = buildFullyValidJwt(clientId, sub);

        OAuth2TokenValidatorResult audienceResult = audienceValidator.validate(jwt);
        OAuth2TokenValidatorResult subResult = subValidator.validate(jwt);

        assert !audienceResult.hasErrors() :
                "Expected audience validation success but got errors: " + audienceResult.getErrors();
        assert !subResult.hasErrors() :
                "Expected sub validation success but got errors: " + subResult.getErrors();
    }

    // --- Arbitraries ---

    @Provide
    Arbitrary<String> nonMatchingClientId() {
        return Arbitraries.strings()
                .alpha()
                .ofMinLength(5)
                .ofMaxLength(30)
                .filter(s -> !ALLOWED_CLIENT_IDS.contains(s));
    }

    @Provide
    Arbitrary<List<String>> nonMatchingAudiences() {
        return Arbitraries.strings()
                .alpha()
                .ofMinLength(5)
                .ofMaxLength(30)
                .filter(s -> !ALLOWED_CLIENT_IDS.contains(s))
                .list()
                .ofMinSize(0)
                .ofMaxSize(5);
    }

    @Provide
    Arbitrary<String> matchingClientId() {
        return Arbitraries.of(ALLOWED_CLIENT_IDS);
    }

    @Provide
    Arbitrary<List<String>> matchingAudiences() {
        // At least one matching client ID in the audience list
        Arbitrary<String> matchingId = Arbitraries.of(ALLOWED_CLIENT_IDS);
        Arbitrary<List<String>> extraIds = Arbitraries.strings()
                .alpha()
                .ofMinLength(5)
                .ofMaxLength(20)
                .list()
                .ofMinSize(0)
                .ofMaxSize(3);

        return Combinators.combine(matchingId, extraIds).as((match, extras) -> {
            var combined = new java.util.ArrayList<>(extras);
            combined.add(match);
            return List.copyOf(combined);
        });
    }

    @Provide
    Arbitrary<String> blankOrNullSub() {
        return Arbitraries.of("", " ", "  ", "   ", "\t", "\n", " \t\n ");
    }

    @Provide
    Arbitrary<String> validSub() {
        return Arbitraries.strings()
                .alpha()
                .ofMinLength(1)
                .ofMaxLength(50);
    }

    // --- JWT Builder Helpers ---

    private Jwt buildJwtWithAudience(String clientId, List<String> audiences) {
        Instant issuedAt = Instant.now().minusSeconds(60);
        Instant expiresAt = Instant.now().plusSeconds(3600);

        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "test-user-123");
        claims.put("iss", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool");
        claims.put("exp", expiresAt);
        claims.put("iat", issuedAt);
        if (clientId != null) {
            claims.put("client_id", clientId);
        }
        if (audiences != null && !audiences.isEmpty()) {
            claims.put("aud", audiences);
        }

        var builder = Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .header("kid", "test-kid")
                .subject("test-user-123")
                .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool")
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .claim("client_id", clientId);

        if (audiences != null && !audiences.isEmpty()) {
            builder.audience(audiences);
        }

        return builder.build();
    }

    private Jwt buildJwtWithSub(String sub) {
        Instant issuedAt = Instant.now().minusSeconds(60);
        Instant expiresAt = Instant.now().plusSeconds(3600);

        var builder = Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .header("kid", "test-kid")
                .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool")
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .claim("client_id", "allowed-client-1");

        if (sub != null && !sub.isEmpty()) {
            builder.subject(sub);
        }
        // For blank-but-non-empty strings (spaces, tabs), we set them via subject
        if (sub != null && !sub.isEmpty()) {
            builder.subject(sub);
        }

        return builder.build();
    }

    private Jwt buildFullyValidJwt(String clientId, String sub) {
        Instant issuedAt = Instant.now().minusSeconds(60);
        Instant expiresAt = Instant.now().plusSeconds(3600);

        return Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .header("kid", "test-kid")
                .subject(sub)
                .issuer("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TestPool")
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .claim("client_id", clientId)
                .audience(List.of(clientId))
                .build();
    }
}
