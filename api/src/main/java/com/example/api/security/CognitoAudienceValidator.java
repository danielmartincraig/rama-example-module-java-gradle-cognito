package com.example.api.security;

import java.util.List;
import java.util.Set;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Validates that a Cognito JWT contains an allowed client ID in either
 * the {@code client_id} claim (access tokens) or the {@code aud} claim (ID tokens).
 */
public class CognitoAudienceValidator implements OAuth2TokenValidator<Jwt> {

    private final Set<String> allowedClientIds;

    public CognitoAudienceValidator(List<String> allowedClientIds) {
        this.allowedClientIds = Set.copyOf(allowedClientIds);
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        String clientId = jwt.getClaimAsString("client_id");
        List<String> audiences = jwt.getAudience();

        boolean clientIdMatch = clientId != null && allowedClientIds.contains(clientId);
        boolean audienceMatch = audiences != null
                && audiences.stream().anyMatch(allowedClientIds::contains);

        if (clientIdMatch || audienceMatch) {
            return OAuth2TokenValidatorResult.success();
        }
        return OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "Token audience/client_id not in allowed set", null)
        );
    }
}
