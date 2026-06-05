package com.example.api.config;

import java.util.List;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.server.authentication.ServerBearerTokenAuthenticationConverter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.ServerAuthenticationConverter;
import org.springframework.util.AntPathMatcher;

import com.example.api.security.CognitoAccessDeniedHandler;
import com.example.api.security.CognitoAuthFailureHandler;
import com.example.api.security.CognitoJwtAuthenticationConverter;

import reactor.core.publisher.Mono;

/**
 * Central security configuration that assembles the reactive {@link SecurityWebFilterChain}.
 * <p>
 * Wires CSRF disabled (stateless API), public/admin path matchers,
 * OAuth2 resource server with Cognito JWT decoder and authentication converter,
 * custom authentication entry point and access denied handler, and role hierarchy.
 */
@Configuration
@EnableWebFluxSecurity
@EnableConfigurationProperties({CognitoProperties.class, AppSecurityProperties.class})
public class SecurityConfig {

    private final AppSecurityProperties securityProperties;

    public SecurityConfig(AppSecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
    }

    @Bean
    public SecurityWebFilterChain securityFilterChain(
            ServerHttpSecurity http,
            ReactiveJwtDecoder jwtDecoder,
            CognitoJwtAuthenticationConverter jwtConverter,
            CognitoAuthFailureHandler authFailureHandler,
            CognitoAccessDeniedHandler accessDeniedHandler
    ) {
        String[] publicPaths = securityProperties.publicPaths().toArray(String[]::new);
        String[] adminPaths = securityProperties.adminPaths().toArray(String[]::new);

        return http
            .csrf(ServerHttpSecurity.CsrfSpec::disable)
            .authorizeExchange(exchanges -> {
                if (publicPaths.length > 0) {
                    exchanges.pathMatchers(publicPaths).permitAll();
                }
                if (adminPaths.length > 0) {
                    exchanges.pathMatchers(adminPaths).hasRole("ADMIN");
                }
                exchanges.anyExchange().authenticated();
            })
            .oauth2ResourceServer(oauth2 -> oauth2
                .jwt(jwt -> jwt
                    .jwtDecoder(jwtDecoder)
                    .jwtAuthenticationConverter(jwtConverter)
                )
                .bearerTokenConverter(publicPathSkippingConverter(securityProperties.publicPaths()))
                .authenticationEntryPoint(authFailureHandler)
            )
            .exceptionHandling(e -> e
                .accessDeniedHandler(accessDeniedHandler)
            )
            .build();
    }

    @Bean
    public RoleHierarchy roleHierarchy() {
        return RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER");
    }

    /**
     * Creates a bearer token converter that skips token extraction on public paths.
     * This ensures that invalid/malformed tokens on public endpoints do not trigger
     * authentication failure (requirement 1.5).
     */
    private ServerAuthenticationConverter publicPathSkippingConverter(List<String> publicPaths) {
        ServerBearerTokenAuthenticationConverter delegate = new ServerBearerTokenAuthenticationConverter();
        AntPathMatcher pathMatcher = new AntPathMatcher();

        return exchange -> {
            ServerHttpRequest request = exchange.getRequest();
            String path = request.getPath().value();

            boolean isPublic = publicPaths.stream()
                .anyMatch(pattern -> pathMatcher.match(pattern, path));

            if (isPublic) {
                return Mono.empty();
            }

            return delegate.convert(exchange);
        };
    }
}
