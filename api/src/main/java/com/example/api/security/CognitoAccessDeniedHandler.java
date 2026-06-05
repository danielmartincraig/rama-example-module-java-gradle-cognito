package com.example.api.security;

import java.util.Collection;
import java.util.Collections;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.server.authorization.ServerAccessDeniedHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

@Component
public class CognitoAccessDeniedHandler implements ServerAccessDeniedHandler {

    private final SecurityEventLogger logger;

    public CognitoAccessDeniedHandler(SecurityEventLogger logger) {
        this.logger = logger;
    }

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, AccessDeniedException ex) {
        String path = exchange.getRequest().getPath().value();
        String method = exchange.getRequest().getMethod().name();

        return ReactiveSecurityContextHolder.getContext()
            .map(SecurityContext::getAuthentication)
            .map(auth -> auth != null ? auth.getName() : "unknown")
            .defaultIfEmpty("unknown")
            .doOnNext(sub -> {
                Collection<String> required = extractRequiredRoles(ex);
                logger.logAuthorizationFailure(sub, required, path, method);
            })
            .then(writeError(exchange));
    }

    private Mono<Void> writeError(ServerWebExchange exchange) {
        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
        return exchange.getResponse().setComplete();
    }

    private Collection<String> extractRequiredRoles(AccessDeniedException ex) {
        return Collections.emptyList();
    }
}
