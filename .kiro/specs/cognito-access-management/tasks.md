# Implementation Plan: Cognito Access Management

## Overview

Implement AWS Cognito JWT-based authentication and authorization for the Spring Boot WebFlux API in the `api/` module. The implementation follows the reactive resource server pattern using Spring Security OAuth2, with custom validators, group-to-role mapping, and centralized security event logging.

## Tasks

- [x] 1. Add dependencies and update configuration files
  - Add `spring-boot-starter-oauth2-resource-server` to `api/build.gradle`
  - Add `net.jqwik:jqwik:1.9.3` and `net.jqwik:jqwik-spring:0.14.0` test dependencies to `api/build.gradle`
  - Add `jqwik` and `jqwik-spring` version entries to `gradle/libs.versions.toml`
  - Add Cognito configuration stubs to `api/src/resources/application.yaml` following the schema in the design (region, user-pool-id, allowed-client-ids, group-role-mappings, jwks-cache)
  - _Requirements: 5.1, 5.4_

- [x] 2. Implement `CognitoProperties` configuration record
  - [x] 2.1 Create `CognitoProperties` in package `com.example.api.config`
    - Implement as a `@ConfigurationProperties(prefix = "cognito")` `@Validated` Java record with fields: `region`, `userPoolId`, `allowedClientIds`, `groupRoleMappings`, `jwksCache`
    - Add Bean Validation annotations: `@NotBlank` on `region` and `userPoolId`, `@NotEmpty @Size(min=1, max=10)` on `allowedClientIds`
    - Add default-value compact constructor (null-safe defaults for `groupRoleMappings` and `jwksCache`)
    - Implement `issuerUri()` and `jwksUri()` derived methods
    - Implement nested `JwksCache` record with `@Min(1) @Max(1440)` on `ttlMinutes`
    - _Requirements: 5.1, 5.2, 5.3, 5.4_

  - [x] 2.2 Write unit tests for `CognitoProperties` validation (`CognitoPropertiesValidationTest`)
    - Test that missing `region`, `userPoolId`, or empty `allowedClientIds` causes a `BindException` / startup failure
    - Test that `groupRoleMappings` defaults to empty map when absent
    - Test that `jwksCache` defaults to 60 minutes when absent
    - Test `issuerUri()` and `jwksUri()` return correctly formatted URLs
    - _Requirements: 5.1, 5.2, 5.3, 5.4_

- [x] 3. Implement `SecurityEventLogger`
  - [x] 3.1 Create `SecurityEventLogger` in package `com.example.api.security`
    - Implement as a `@Component` with SLF4J logger
    - Implement `logTokenValidationFailure(String reason, String path, String method)` at WARN level
    - Implement `logAuthorizationFailure(String sub, Collection<String> requiredRoles, String path, String method)` at WARN level
    - Implement `logAuthSuccess(String sub, String path)` at DEBUG level
    - Implement `logJwksUnreachable(String jwksUri, String path)` at ERROR level
    - Ensure no method logs any JWT claim value other than `sub`
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5_

  - [x] 3.2 Write property test for `SecurityEventLogger` (`SecurityEventLoggerTest`)
    - **Property 11: Log Content Invariant**
    - **Validates: Requirements 7.1, 7.2, 7.3, 7.4**
    - For any combination of sub, path, method, and requiredRoles, verify that log entries contain sub, path, and method and do not contain any forbidden claim values (email, phone_number, name, cognito:username, raw token strings)
    - Use a `ListAppender` or log capture to inspect log output programmatically

- [x] 4. Implement `GroupRoleMapper`
  - [x] 4.1 Create `GroupRoleMapper` in package `com.example.api.security`
    - Implement as a `@Component` accepting `CognitoProperties` in its constructor
    - Implement `toAuthorities(@Nullable List<String> groups)` returning `Collection<GrantedAuthority>`
    - Groups not in the configured mapping are silently ignored
    - Null or empty input returns an empty collection
    - Prefix each mapped role name with `"ROLE_"` to produce `SimpleGrantedAuthority`
    - _Requirements: 3.2, 3.3, 8.3_

  - [x] 4.2 Write property test for `GroupRoleMapper` (`GroupRoleMapperTest`)
    - **Property 7: Group-to-Role Mapping Correctness**
    - **Validates: Requirements 3.2, 3.3, 8.3**
    - For any list of group names and any configured mapping, assert the result is exactly the image of the intersection (no extras, no omissions)
    - Include a null/empty groups sub-property asserting empty result

- [x] 5. Implement JWT validators: `CognitoAudienceValidator` and `SubClaimValidator`
  - [x] 5.1 Create `CognitoAudienceValidator` in package `com.example.api.security`
    - Implement `OAuth2TokenValidator<Jwt>` checking that either `client_id` claim or `aud` claim contains at least one allowed client ID from the configured set
    - Return `OAuth2TokenValidatorResult.failure(...)` with error code `"invalid_token"` when neither matches
    - _Requirements: 2.6_

  - [x] 5.2 Create `SubClaimValidator` in package `com.example.api.security`
    - Implement `OAuth2TokenValidator<Jwt>` that rejects tokens where `sub` is null or blank
    - Return `OAuth2TokenValidatorResult.failure(...)` with error code `"invalid_token"` when sub is missing
    - _Requirements: 3.5_

  - [x] 5.3 Write property test for JWT claims validation (`JwtClaimsValidationTest`)
    - **Property 4: JWT Claims Validation Correctness**
    - **Validates: Requirements 2.2, 2.3, 2.4, 2.5, 2.6, 2.7**
    - For any JWT violating exactly one of: invalid signature, expired `exp`, wrong `iss`, wrong audience/client_id — assert HTTP 401
    - For a JWT satisfying all four conditions plus present `sub` — assert successful validation

- [x] 6. Implement `CognitoJwtDecoderFactory`
  - [x] 6.1 Create `CognitoJwtDecoderFactory` in package `com.example.api.security`
    - Implement as a `@Component` accepting `CognitoProperties` and `SecurityEventLogger`
    - Expose a `@Bean ReactiveJwtDecoder cognitoJwtDecoder()` method
    - Build `NimbusReactiveJwtDecoder` using `JWKSourceBuilder` with configurable TTL from `props.jwksCache().ttlMinutes()`, cache + refresh TTL set equally, and `retrying(false)`
    - Compose validators: `JwtTimestampValidator`, `JwtIssuerValidator`, `CognitoAudienceValidator`, `SubClaimValidator` into a `DelegatingOAuth2TokenValidator`
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 6.1, 6.2, 6.3, 6.4, 6.5_

  - [x] 6.2 Write property test for JWKS cache behavior (`JwksCacheTest`)
    - **Property 12: JWKS Cache Miss Triggers Re-fetch**
    - **Validates: Requirements 6.2, 6.3, 6.4**
    - For any token with a `kid` not in the current cache, verify a network request is made to the JWKS endpoint before the final accept/reject decision
    - Use a mock/stub JWKS server or `MockWebServer` to observe re-fetch calls

- [x] 7. Implement `CognitoJwtAuthenticationConverter`
  - [x] 7.1 Create `CognitoJwtAuthenticationConverter` in package `com.example.api.security`
    - Implement as a `@Component` accepting `GroupRoleMapper` and `SecurityEventLogger`
    - Implement `Converter<Jwt, Mono<AbstractAuthenticationToken>>`
    - Extract `cognito:groups` claim as `List<String>`, delegate to `GroupRoleMapper.toAuthorities()`
    - Construct and return `JwtAuthenticationToken(jwt, authorities, sub)`
    - Call `logger.logAuthSuccess(sub, "jwt-conversion")`
    - _Requirements: 3.1, 3.2, 3.3, 3.4_

  - [x] 7.2 Write property test for principal extraction (`PrincipalExtractionTest`)
    - **Property 8: Principal Sub Extraction**
    - **Validates: Requirements 3.1**
    - For any valid JWT containing a `sub` claim with value `s`, assert the resulting `JwtAuthenticationToken.getName()` equals `s`

- [x] 8. Implement error handlers: `CognitoAuthFailureHandler` and `CognitoAccessDeniedHandler`
  - [x] 8.1 Create `CognitoAuthFailureHandler` in package `com.example.api.security`
    - Implement `ServerAuthenticationFailureHandler` accepting `SecurityEventLogger` and `CognitoProperties`
    - Distinguish JWKS connectivity failures (cause is `JOSEException` with "unreachable" in message) → HTTP 503
    - All other authentication failures → HTTP 401 with `WWW-Authenticate: Bearer` response header
    - Delegate logging to `SecurityEventLogger`
    - _Requirements: 1.2, 1.3, 2.3, 2.4, 2.5, 2.6, 2.8, 6.5_

  - [x] 8.2 Create `CognitoAccessDeniedHandler` in package `com.example.api.security`
    - Implement `ServerAccessDeniedHandler` accepting `SecurityEventLogger`
    - Retrieve `sub` from `ReactiveSecurityContextHolder`; default to `"unknown"` if not available
    - Log authorization failure via `SecurityEventLogger.logAuthorizationFailure()`
    - Return HTTP 403
    - _Requirements: 4.2_

- [x] 9. Implement `SecurityConfig` and wire the filter chain
  - [x] 9.1 Create `SecurityConfig` in package `com.example.api.config`
    - Annotate with `@Configuration`, `@EnableWebFluxSecurity`, `@EnableConfigurationProperties(CognitoProperties.class)`
    - Declare `SecurityWebFilterChain` bean wiring: disable CSRF, stateless session, path matchers for public/admin paths, `oauth2ResourceServer` with `cognitoJwtDecoder` and `CognitoJwtAuthenticationConverter`, `CognitoAuthFailureHandler`, `CognitoAccessDeniedHandler`
    - Declare `RoleHierarchy` bean using `RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER")`
    - Read public and admin path lists from `application.yaml` (e.g., via `AppSecurityProperties` or inline `@Value`)
    - _Requirements: 1.4, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7_

  - [x] 9.2 Write property test for role authorization enforcement (`RoleAuthorizationTest`)
    - **Property 9: Role Authorization Enforcement**
    - **Validates: Requirements 4.2, 4.3, 4.4**
    - For any authenticated caller with role set R and any endpoint requiring role set Q, assert HTTP 403 when R ∩ effective(Q) is empty and HTTP 200 when non-empty

  - [x] 9.3 Write property test for role hierarchy (`RoleAuthorizationTest`)
    - **Property 10: Role Hierarchy (ADMIN > USER)**
    - **Validates: Requirements 4.5**
    - Assert callers with `ROLE_ADMIN` can access USER-only endpoints; callers with only `ROLE_USER` cannot access ADMIN-only endpoints

- [x] 10. Checkpoint — Ensure all unit and property tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Write integration tests for the full filter chain
  - [x] 11.1 Create `SecurityConfigIntegrationTest` in `api/test/java/com/example/api`
    - Use `@SpringBootTest(webEnvironment = RANDOM_PORT)` with `@MockBean ReactiveJwtDecoder`
    - Test no `Authorization` header on protected endpoint → 401 with `WWW-Authenticate: Bearer`
    - Test malformed `Authorization` header (non-Bearer, empty token) → 401
    - Test valid token with `ROLE_USER` on USER endpoint → 200
    - Test valid token with `ROLE_USER` on ADMIN endpoint → 403
    - Test valid token with `ROLE_ADMIN` on USER endpoint → 200 (hierarchy)
    - Test valid token with `ROLE_ADMIN` on ADMIN endpoint → 200
    - Test missing/invalid token on public endpoint → request proceeds (200 or downstream response)
    - Test JWKS unreachable → 503
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6_

  - [x] 11.2 Write property test for bearer token extraction (`BearerTokenExtractionTest`)
    - **Property 1: Bearer Token Extraction Correctness**
    - **Validates: Requirements 1.1**
    - For any non-empty token string t, assert the value forwarded to the validator equals t exactly

  - [x] 11.3 Write property test for malformed bearer header rejection (`BearerTokenExtractionTest`)
    - **Property 2: Malformed Bearer Header Rejection**
    - **Validates: Requirements 1.3**
    - For any string not prefixed with "Bearer " or with empty/whitespace-only value after "Bearer ", assert HTTP 401 with `WWW-Authenticate: Bearer`

  - [x] 11.4 Write property test for invalid token passthrough on public endpoints (`BearerTokenExtractionTest`)
    - **Property 3: Invalid Token Passthrough on Public Endpoints**
    - **Validates: Requirements 1.5**
    - For any token that fails validation, assert requests to public endpoints still proceed with no authenticated principal in the security context

- [x] 12. Write claims round-trip and malformed segment tests
  - [x] 12.1 Create `ClaimsRoundTripTest` in `api/test/java/com/example/api`
    - Use a test RSA key to sign JWTs with arbitrary claim maps
    - _Requirements: 8.1_

  - [x] 12.2 Write property test for claims round-trip correctness (`ClaimsRoundTripTest`)
    - **Property 5: Claims Round-Trip Correctness**
    - **Validates: Requirements 8.1**
    - For any well-formed JWT payload, assert all claim names, values, and types are preserved after parsing; assert two parses of the same token produce identical results

  - [x] 12.3 Write property test for malformed segment error identification (`MalformedJwtTest`)
    - **Property 6: Malformed Segment Error Identification**
    - **Validates: Requirements 8.2**
    - For any JWT where one segment is replaced with invalid base64url, assert a parse error identifies the malformed segment and the security filter returns HTTP 401

- [x] 13. Final checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for a faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties using jqwik; each test class is tagged with `// Feature: cognito-access-management, Property N: <property text>`
- Unit and integration tests use JUnit 5, Spring Boot Test, Mockito, and `WebTestClient`
- The `spring-boot-starter-oauth2-resource-server` dependency transitively provides `spring-security-oauth2-jose` and `nimbus-jose-jwt` — no separate version pin is needed
- The `SecurityConfig` must be in a package scanned by `@SpringBootApplication` (i.e., under `com.example.api`)

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["2.1"] },
    { "id": 1, "tasks": ["2.2", "3.1", "4.1"] },
    { "id": 2, "tasks": ["3.2", "4.2", "5.1", "5.2"] },
    { "id": 3, "tasks": ["5.3", "6.1"] },
    { "id": 4, "tasks": ["6.2", "7.1"] },
    { "id": 5, "tasks": ["7.2", "8.1", "8.2"] },
    { "id": 6, "tasks": ["9.1"] },
    { "id": 7, "tasks": ["9.2", "9.3", "11.1"] },
    { "id": 8, "tasks": ["11.2", "11.3", "11.4", "12.1"] },
    { "id": 9, "tasks": ["12.2", "12.3"] }
  ]
}
```
