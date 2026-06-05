package com.example.api.security;

import java.util.Collection;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class SecurityEventLogger {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventLogger.class);

    /** WARN: token validation failure — logs reason, path, method. Never logs the token string. */
    public void logTokenValidationFailure(String reason, String path, String method) {
        log.warn("Token validation failed: reason={}, method={}, path={}", reason, method, path);
    }

    /** WARN: authorization failure — logs sub, required roles, path, method. */
    public void logAuthorizationFailure(String sub, Collection<String> requiredRoles,
                                        String path, String method) {
        log.warn("Authorization denied: sub={}, requiredRoles={}, method={}, path={}",
                 sub, requiredRoles, method, path);
    }

    /** DEBUG: successful token validation. */
    public void logAuthSuccess(String sub, String path) {
        log.debug("Token validated: sub={}, path={}", sub, path);
    }

    /** ERROR: JWKS endpoint unreachable. */
    public void logJwksUnreachable(String jwksUri, String path) {
        log.error("JWKS endpoint unreachable: uri={}, path={}", jwksUri, path);
    }
}
