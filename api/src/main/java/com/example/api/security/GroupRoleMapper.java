package com.example.api.security;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import org.springframework.lang.Nullable;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;

import com.example.api.config.CognitoProperties;

/**
 * Maps Cognito group names to Spring Security GrantedAuthority instances
 * using the configured group-role mappings.
 */
@Component
public class GroupRoleMapper {

    private final Map<String, String> groupRoleMappings;

    public GroupRoleMapper(CognitoProperties props) {
        this.groupRoleMappings = props.groupRoleMappings();
    }

    /**
     * Maps a list of Cognito group names to Spring Security GrantedAuthority instances.
     * Groups without a configured mapping are silently ignored.
     * A null or empty input list returns an empty collection.
     */
    public Collection<GrantedAuthority> toAuthorities(@Nullable List<String> groups) {
        if (groups == null || groups.isEmpty()) {
            return Collections.emptyList();
        }
        return groups.stream()
            .map(groupRoleMappings::get)
            .filter(Objects::nonNull)
            .map(role -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + role))
            .collect(Collectors.toUnmodifiableList());
    }
}
