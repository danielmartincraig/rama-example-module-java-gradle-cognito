package com.example.api.config;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Binds the {@code app.security} namespace from application.yaml,
 * providing configurable public and admin path patterns for the security filter chain.
 */
@ConfigurationProperties(prefix = "app.security")
public record AppSecurityProperties(
    List<String> publicPaths,
    List<String> adminPaths
) {
    public AppSecurityProperties {
        if (publicPaths == null) publicPaths = List.of();
        if (adminPaths == null) adminPaths = List.of();
    }
}
