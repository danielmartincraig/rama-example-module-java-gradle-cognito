package com.example.api.config;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import jakarta.validation.Valid;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.util.List;
import java.util.Map;

@ConfigurationProperties(prefix = "cognito")
@Validated
public record CognitoProperties(

    @NotBlank
    String region,

    @NotBlank
    String userPoolId,

    @NotEmpty
    @Size(min = 1, max = 10)
    List<String> allowedClientIds,

    // Optional: Cognito group name → Role name (e.g., "admins" → "ADMIN")
    Map<String, String> groupRoleMappings,

    @Valid
    JwksCache jwksCache
) {
    public CognitoProperties {
        if (groupRoleMappings == null) groupRoleMappings = Map.of();
        if (jwksCache == null) jwksCache = new JwksCache(60);
    }

    /** Derives the issuer URL from region + pool ID. */
    public String issuerUri() {
        return "https://cognito-idp." + region + ".amazonaws.com/" + userPoolId;
    }

    /** Derives the JWKS URI from issuer URL. */
    public String jwksUri() {
        return issuerUri() + "/.well-known/jwks.json";
    }

    @Validated
    public record JwksCache(
        @Min(1) @Max(1440)
        int ttlMinutes
    ) {}
}
