package com.example.api.security;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import com.nimbusds.jose.JOSEException;
import com.example.api.config.CognitoProperties;

import reactor.core.publisher.Mono;

/**
 * Handles authentication failures for the Cognito resource server.
 * <p>
 * Distinguishes JWKS connectivity failures (HTTP 503) from token validation failures (HTTP 401).
 * Delegates all security event logging to {@link SecurityEventLogger}.
 */
@Component
public class CognitoAuthFailureHandler implements ServerAuthenticationEntryPoint {

    private final SecurityEventLogger logger;
    private final CognitoProperties props;

    public CognitoAuthFailureHandler(SecurityEventLogger logger, CognitoProperties props) {
        this.logger = logger;
        this.props = props;
    }

    @Override
    public Mono<Void> commence(ServerWebExchange exchange, AuthenticationException ex) {
        String path = exchange.getRequest().getPath().value();
        String method = exchange.getRequest().getMethod().name();

        if (isJwksConnectivityFailure(ex)) {
            logger.logJwksUnreachable(props.jwksUri(), path);
            return writeError(exchange, HttpStatus.SERVICE_UNAVAILABLE);
        }

        String reason = ex.getMessage();
        logger.logTokenValidationFailure(reason, path, method);
        exchange.getResponse().getHeaders().set(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return writeError(exchange, HttpStatus.UNAUTHORIZED);
    }

    private boolean isJwksConnectivityFailure(AuthenticationException ex) {
        // The exception chain from Spring Security is:
        // InvalidBearerTokenException → BadJwtException → JOSEException
        // Check both direct cause and nested cause for JOSEException
        Throwable cause = ex.getCause();
        if (cause instanceof JOSEException) {
            return ex.getMessage() != null && ex.getMessage().contains("unreachable");
        }
        if (cause != null && cause.getCause() instanceof JOSEException) {
            return ex.getMessage() != null && ex.getMessage().contains("unreachable");
        }
        return false;
    }

    private Mono<Void> writeError(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }
}
