// Feature: cognito-access-management, Property 7: Group-to-Role Mapping Correctness
package com.example.api.security;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.security.core.GrantedAuthority;

import com.example.api.config.CognitoProperties;
import com.example.api.security.GroupRoleMapper;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.Size;

/**
 * Property-based tests for GroupRoleMapper.
 *
 * Validates: Requirements 3.2, 3.3, 8.3
 */
class GroupRoleMapperTest {

    /**
     * Property 7: Group-to-Role Mapping Correctness
     *
     * For any arbitrary mapping M and any list of group names G, the output authorities
     * should be exactly the set { "ROLE_" + M[g] | g ∈ G ∩ keys(M) }.
     *
     * Validates: Requirements 3.2, 3.3, 8.3
     */
    @Property
    void mappingProducesExactImageOfIntersection(
            @ForAll("groupRoleMappings") Map<String, String> mapping,
            @ForAll("groupNames") List<String> groups) {

        GroupRoleMapper mapper = buildMapper(mapping);
        Collection<GrantedAuthority> authorities = mapper.toAuthorities(groups);

        // Expected: image of intersection of groups with keys(mapping)
        Set<String> expected = groups.stream()
                .filter(mapping::containsKey)
                .map(mapping::get)
                .map(role -> "ROLE_" + role)
                .collect(Collectors.toSet());

        Set<String> actual = authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        assert actual.equals(expected) :
                "Expected authorities " + expected + " but got " + actual;
    }

    /**
     * Null groups always produces empty result.
     *
     * Validates: Requirements 3.2, 3.3, 8.3
     */
    @Property
    void nullGroupsReturnsEmpty(@ForAll("groupRoleMappings") Map<String, String> mapping) {
        GroupRoleMapper mapper = buildMapper(mapping);
        Collection<GrantedAuthority> authorities = mapper.toAuthorities(null);

        assert authorities.isEmpty() :
                "Expected empty authorities for null groups but got " + authorities;
    }

    /**
     * Empty groups always produces empty result.
     *
     * Validates: Requirements 3.2, 3.3, 8.3
     */
    @Property
    void emptyGroupsReturnsEmpty(@ForAll("groupRoleMappings") Map<String, String> mapping) {
        GroupRoleMapper mapper = buildMapper(mapping);
        Collection<GrantedAuthority> authorities = mapper.toAuthorities(Collections.emptyList());

        assert authorities.isEmpty() :
                "Expected empty authorities for empty groups but got " + authorities;
    }

    /**
     * Groups with no matching keys in the mapping produces empty result.
     *
     * Validates: Requirements 3.2, 3.3, 8.3
     */
    @Property
    void unmappedGroupsReturnEmpty(
            @ForAll("groupRoleMappings") Map<String, String> mapping,
            @ForAll("unmappedGroupNames") @Size(min = 1, max = 10) List<String> groups) {

        // Ensure none of the groups are keys in the mapping
        List<String> filteredGroups = groups.stream()
                .map(g -> g + "_UNMAPPED_SUFFIX")
                .filter(g -> !mapping.containsKey(g))
                .collect(Collectors.toList());

        // If after filtering all got removed (unlikely), just use an unambiguously unmapped name
        if (filteredGroups.isEmpty()) {
            filteredGroups = List.of("__definitely_not_a_mapped_group__");
        }

        GroupRoleMapper mapper = buildMapper(mapping);
        Collection<GrantedAuthority> authorities = mapper.toAuthorities(filteredGroups);

        assert authorities.isEmpty() :
                "Expected empty authorities for unmapped groups but got " + authorities;
    }

    // --- Arbitraries ---

    @Provide
    Arbitrary<Map<String, String>> groupRoleMappings() {
        Arbitrary<String> groupKeys = Arbitraries.strings()
                .alpha()
                .ofMinLength(1)
                .ofMaxLength(20);
        Arbitrary<String> roleValues = Arbitraries.strings()
                .alpha()
                .ofMinLength(1)
                .ofMaxLength(15);
        return Arbitraries.maps(groupKeys, roleValues)
                .ofMinSize(0)
                .ofMaxSize(10);
    }

    @Provide
    Arbitrary<List<String>> groupNames() {
        return Arbitraries.strings()
                .alpha()
                .ofMinLength(1)
                .ofMaxLength(20)
                .list()
                .ofMinSize(0)
                .ofMaxSize(15);
    }

    @Provide
    Arbitrary<List<String>> unmappedGroupNames() {
        return Arbitraries.strings()
                .alpha()
                .ofMinLength(1)
                .ofMaxLength(15)
                .list()
                .ofMinSize(1)
                .ofMaxSize(10);
    }

    // --- Helpers ---

    private GroupRoleMapper buildMapper(Map<String, String> mapping) {
        CognitoProperties props = new CognitoProperties(
                "us-east-1",
                "us-east-1_TestPool",
                List.of("test-client-id"),
                mapping,
                new CognitoProperties.JwksCache(60)
        );
        return new GroupRoleMapper(props);
    }
}
