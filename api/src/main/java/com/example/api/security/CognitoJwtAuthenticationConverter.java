package com.example.api.security;

import java.util.Collection;
import java.util.List;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import reactor.core.publisher.Mono;

/**
 * Converts a validated Cognito JWT into a JwtAuthenticationToken with
 * group-derived authorities. Extracts cognito:groups claim and delegates
 * to GroupRoleMapper for role resolution.
 */
@Component
public class CognitoJwtAuthenticationConverter
        implements Converter<Jwt, Mono<AbstractAuthenticationToken>> {

    private final GroupRoleMapper groupRoleMapper;
    private final SecurityEventLogger logger;

    public CognitoJwtAuthenticationConverter(GroupRoleMapper groupRoleMapper, SecurityEventLogger logger) {
        this.groupRoleMapper = groupRoleMapper;
        this.logger = logger;
    }

    @Override
    public Mono<AbstractAuthenticationToken> convert(Jwt jwt) {
        List<String> groups = jwt.getClaimAsStringList("cognito:groups");
        Collection<GrantedAuthority> authorities = groupRoleMapper.toAuthorities(groups);
        String sub = jwt.getSubject();
        logger.logAuthSuccess(sub, "jwt-conversion");
        return Mono.just(new JwtAuthenticationToken(jwt, authorities, sub));
    }
}
