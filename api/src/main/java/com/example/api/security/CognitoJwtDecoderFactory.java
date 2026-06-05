package com.example.api.security;

import java.util.ArrayList;
import java.util.List;

import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.stereotype.Component;

import com.example.api.config.CognitoProperties;

/**
 * Constructs a {@link ReactiveJwtDecoder} backed by a {@link NimbusReactiveJwtDecoder}
 * configured for the Cognito JWKS endpoint with custom claim validators.
 */
@Component
public class CognitoJwtDecoderFactory {

    private final CognitoProperties props;
    private final SecurityEventLogger logger;

    public CognitoJwtDecoderFactory(CognitoProperties props, SecurityEventLogger logger) {
        this.props = props;
        this.logger = logger;
    }

    @Bean
    public ReactiveJwtDecoder cognitoJwtDecoder() {
        NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder
            .withJwkSetUri(props.jwksUri())
            .build();

        decoder.setJwtValidator(jwtValidators());
        return decoder;
    }

    private OAuth2TokenValidator<Jwt> jwtValidators() {
        List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
        validators.add(new JwtTimestampValidator());
        validators.add(new JwtIssuerValidator(props.issuerUri()));
        validators.add(new CognitoAudienceValidator(props.allowedClientIds()));
        validators.add(new SubClaimValidator());
        return new DelegatingOAuth2TokenValidator<>(validators);
    }
}
