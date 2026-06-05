# Design Document: Cognito Access Management

## Overview

This design describes the technical implementation of Cognito-based authentication and authorization for the `com.example.api` Spring Boot WebFlux application.

The API is a reactive application running on Spring WebFlux with Spring Security already on the classpath. The feature is implemented as a reactive resource server that validates AWS Cognito-issued JWT access tokens on each incoming request, extracts caller identity and group-derived roles, and enforces role-based access control. All Cognito-specific settings are externalized to `application.yaml` or environment variables, making the same artifact deployable across environments.

### Key Design Decisions

**Spring Security OAuth2 Resource Server over a hand-rolled filter.** Spring Security 6/7 ships a first-class reactive JWT resource server (via `spring-boot-starter-oauth2-resource-server`, which brings in `spring-security-oauth2-jose` and transitively `nimbus-jose-jwt`). This is preferred over hand-rolling a `WebFilter` because the framework handles bearer token extraction, the `AuthenticationWebFilter` placement in the chain, `ReactiveSecurityContextHolder` population, 401/403 error response writing, and CSRF/session management defaults for stateless APIs. Custom behavior (Cognito-specific claim validation, group→role mapping, role hierarchy, JWKS cache TTL) is injected through the framework's extension points.

**nimbus-jose-jwt via Spring's `NimbusReactiveJwtDecoder`.** The `NimbusReactiveJwtDecoder` wraps nimbus-jose-jwt's `RemoteJWKSet` / `JWKSourceBuilder` API, giving us configurable cache TTL, on-demand rotation (re-fetch on unknown `kid`), and non-blocking JWKS retrieval via Spring's `WebClient`. nimbus-jose-jwt is already a transitive dependency of `spring-security-oauth2-jose`; no separate version pin is needed in `build.gradle`.

**Custom `ReactiveJwtAuthenticationConverter` for group→role mapping.** Spring's `JwtGrantedAuthoritiesConverter` maps `scope`/`scp` claims. Cognito uses `cognito:groups`, so a custom converter reads that claim, applies the configured mapping, and emits `SimpleGrantedAuthority("ROLE_ADMIN")` / `SimpleGrantedAuthority("ROLE_USER")` tokens. The Spring Security `RoleHierarchyImpl` wires ADMIN → USER so no custom hierarchy logic is needed in the converter.

**`@ConfigurationProperties` binding with validation.** All configuration is bound to a `CognitoProperties` record annotated with `@ConfigurationProperties("cognito")` and JSR-303 (`@NotBlank`, `@Size`, `@NotEmpty`) annotations. `@EnableConfigurationProperties` causes a startup failure with a descriptive message when required properties are absent.

**Security event logging via a `ServerAuthenticationFailureHandler`, `ServerAccessDeniedHandler`, and a custom `ReactiveJwtDecoder` delegate.** Rather than spreading logging across components, each cross-cutting logging concern is handled at the well-defined extension point where the relevant event is raised.

---

## Architecture

### Component Interaction Diagram

```mermaid
flowchart TD
    Client -->|HTTP request + Bearer token| SecurityFilterChain

    subgraph SecurityFilterChain["Spring Security Reactive Filter Chain"]
        direction TB
        BearerExtractionFilter["AuthenticationWebFilter\n(Bearer extraction +\ntoken validation)"]
        AuthzFilter["AuthorizationWebFilter\n(role-based access)"]
    end

    BearerExtractionFilter -->|JWT string| CognitoJwtDecoder
    CognitoJwtDecoder -->|kid lookup| JwksCache
    JwksCache -->|cache miss / TTL expired| CognitoJwksEndpoint["Cognito JWKS Endpoint\n(AWS)"]
    CognitoJwtDecoder -->|Jwt claims| CognitoAuthConverter
    CognitoAuthConverter -->|group names| GroupRoleMapper
    GroupRoleMapper -->|GrantedAuthorities| ReactiveSecurityContextHolder

    BearerExtractionFilter -->|failure| SecurityEventLogger
    AuthzFilter -->|403| SecurityEventLogger

    SecurityFilterChain -->|SecurityContext| DownstreamHandlers["Controllers / Services"]

    CognitoProperties["CognitoProperties\n(@ConfigurationProperties)"] -->|configures| CognitoJwtDecoder
    CognitoProperties -->|configures| GroupRoleMapper
    CognitoProperties -->|configures| SecurityConfig
```

### Layer Responsibilities

| Layer | Class / Interface | Responsibility |
|---|---|---|
| Configuration | `CognitoProperties` | Bind and validate externalized Cognito settings at startup |
| Security configuration | `SecurityConfig` | Assemble `SecurityWebFilterChain`: resource server, role hierarchy, path matchers, error handlers |
| JWT decoding | `CognitoJwtDecoderFactory` | Build a `ReactiveJwtDecoder` backed by a `NimbusReactiveJwtDecoder` with configurable JWKS cache and Cognito-specific validators |
| Principal conversion | `CognitoJwtAuthenticationConverter` | Convert a validated `Jwt` into a `JwtAuthenticationToken` with Cognito group-derived `GrantedAuthority` set |
| Group→role mapping | `GroupRoleMapper` | Pure mapping function from Cognito group names to `GrantedAuthority` instances using the configured map |
| Security event logging | `SecurityEventLogger` | Log auth failures (WARN), auth success (DEBUG), JWKS errors (ERROR); enforces PII exclusion invariant |
| Error handlers | `CognitoAuthFailureHandler`, `CognitoAccessDeniedHandler` | Write 401/503/403 responses and delegate to `SecurityEventLogger` |

---

## Components and Interfaces

### `CognitoProperties`

Bound to the `cognito.*` configuration namespace. Validated at startup with Bean Validation.

```java
@ConfigurationProperties(prefix = "cognito")
@Validated
public record CognitoProperties(

    @NotBlank
    String region,

    @NotBlank
    String userPoolId,

    @NotEmpty
    @Size(min = 1, max = 10)
    List<String> allowedClientIds,

    // Optional: Cognito group name → Role name (e.g., "admins" → "ADMIN")
    Map<String, String> groupRoleMappings,

    JwksCache jwksCache
) {
    public CognitoProperties {
        if (groupRoleMappings == null) groupRoleMappings = Map.of();
        if (jwksCache == null) jwksCache = new JwksCache(60);
    }

    /** Derives the issuer URL from region + pool ID. */
    public String issuerUri() {
        return "https://cognito-idp." + region + ".amazonaws.com/" + userPoolId;
    }

    /** Derives the JWKS URI from region + pool ID. */
    public String jwksUri() {
        return issuerUri() + "/.well-known/jwks.json";
    }

    @Validated
    public record JwksCache(
        @Min(1) @Max(1440)
        int ttlMinutes
    ) {}
}
```

### `SecurityConfig`

The `@Configuration` class that produces the `SecurityWebFilterChain` bean.

```java
@Configuration
@EnableWebFluxSecurity
@EnableConfigurationProperties(CognitoProperties.class)
public class SecurityConfig {

    @Bean
    public SecurityWebFilterChain securityFilterChain(
            ServerHttpSecurity http,
            ReactiveJwtDecoder jwtDecoder,
            CognitoJwtAuthenticationConverter jwtConverter,
            CognitoAuthFailureHandler authFailureHandler,
            CognitoAccessDeniedHandler accessDeniedHandler,
            RoleHierarchy roleHierarchy
    ) {
        return http
            .csrf(ServerHttpSecurity.CsrfSpec::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeExchange(exchanges -> exchanges
                // Public endpoints — configured via CognitoProperties or a separate bean
                .pathMatchers(publicPaths()).permitAll()
                // Endpoints requiring ADMIN role
                .pathMatchers(adminPaths()).hasRole("ADMIN")
                // All other endpoints require authentication only
                .anyExchange().authenticated()
            )
            .oauth2ResourceServer(oauth2 -> oauth2
                .jwt(jwt -> jwt
                    .jwtDecoder(jwtDecoder)
                    .jwtAuthenticationConverter(jwtConverter)
                )
                .authenticationFailureHandler(authFailureHandler)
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

    @Bean
    public RoleHierarchyVoter roleHierarchyVoter(RoleHierarchy roleHierarchy) {
        return new RoleHierarchyVoter(roleHierarchy);
    }
}
```

**Note on path configuration:** Public endpoint paths and role-restricted paths are configurable via a dedicated `EndpointSecurityProperties` nested configuration class (or injected as a `List<String>` via properties), allowing the same artifact to expose different endpoint security policies per environment.

### `CognitoJwtDecoderFactory`

Responsible for constructing a `NimbusReactiveJwtDecoder` with:

- JWKS cache TTL from `CognitoProperties.jwksCache().ttlMinutes()`
- Automatic re-fetch on unknown `kid`
- Custom validators: issuer (`iss`), audience/client_id (`aud`/`client_id`), `sub` presence

```java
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
        Duration cacheTtl = Duration.ofMinutes(props.jwksCache().ttlMinutes());

        // nimbus JWKSourceBuilder handles caching + on-demand rotation (re-fetch on unknown kid)
        JWKSource<SecurityContext> jwkSource = JWKSourceBuilder
            .create(new URL(props.jwksUri()))
            .cache(cacheTtl, cacheTtl)           // TTL for both cache + refresh
            .retrying(false)                      // don't silently retry; surface errors as 503
            .build();

        NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder
            .withJwkSource(jwkSource)
            .build();

        // Compose additional validators
        decoder.setJwtValidator(jwtValidators());
        return decoder;
    }

    private OAuth2TokenValidator<Jwt> jwtValidators() {
        List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
        validators.add(new JwtTimestampValidator());                  // exp, nbf
        validators.add(new JwtIssuerValidator(props.issuerUri()));    // iss
        validators.add(new CognitoAudienceValidator(props.allowedClientIds())); // aud / client_id
        validators.add(new SubClaimValidator());                      // sub presence
        return new DelegatingOAuth2TokenValidator<>(validators);
    }
}
```

### `CognitoAudienceValidator`

Cognito access tokens carry `client_id` rather than the standard `aud` claim for audience. This validator handles both.

```java
public class CognitoAudienceValidator implements OAuth2TokenValidator<Jwt> {

    private final Set<String> allowedClientIds;

    public CognitoAudienceValidator(List<String> allowedClientIds) {
        this.allowedClientIds = Set.copyOf(allowedClientIds);
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        // Cognito access tokens use client_id; ID tokens use aud
        String clientId = jwt.getClaimAsString("client_id");
        List<String> audiences = jwt.getAudience(); // aud claim

        boolean clientIdMatch = clientId != null && allowedClientIds.contains(clientId);
        boolean audienceMatch = audiences != null
            && audiences.stream().anyMatch(allowedClientIds::contains);

        if (clientIdMatch || audienceMatch) {
            return OAuth2TokenValidatorResult.success();
        }
        return OAuth2TokenValidatorResult.failure(
            new OAuth2Error("invalid_token", "Token audience/client_id not in allowed set", null)
        );
    }
}
```

### `SubClaimValidator`

```java
public class SubClaimValidator implements OAuth2TokenValidator<Jwt> {
    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        String sub = jwt.getSubject();
        if (sub != null && !sub.isBlank()) {
            return OAuth2TokenValidatorResult.success();
        }
        return OAuth2TokenValidatorResult.failure(
            new OAuth2Error("invalid_token", "Token missing required sub claim", null)
        );
    }
}
```

### `CognitoJwtAuthenticationConverter`

Converts a validated `Jwt` to a `JwtAuthenticationToken` with Cognito group-derived authorities.

```java
@Component
public class CognitoJwtAuthenticationConverter
        implements Converter<Jwt, Mono<AbstractAuthenticationToken>> {

    private final GroupRoleMapper groupRoleMapper;
    private final SecurityEventLogger logger;

    public CognitoJwtAuthenticationConverter(
            GroupRoleMapper groupRoleMapper,
            SecurityEventLogger logger
    ) {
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
```

### `GroupRoleMapper`

A pure, stateless mapping function. Isolated for independent testability.

```java
@Component
public class GroupRoleMapper {

    private final Map<String, String> groupRoleMappings; // e.g. "admins" → "ADMIN"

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
```

### `SecurityEventLogger`

Centralizes all security-related log output. Enforces the invariant that JWT claim values other than `sub` are never logged.

```java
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
```

### `CognitoAuthFailureHandler`

Handles `AuthenticationException` from the resource server filter. Distinguishes JWKS connectivity failures (503) from token validation failures (401).

```java
@Component
public class CognitoAuthFailureHandler implements ServerAuthenticationFailureHandler {

    private final SecurityEventLogger logger;
    private final CognitoProperties props;

    @Override
    public Mono<Void> onAuthenticationFailure(WebFilterExchange exchange,
                                               AuthenticationException ex) {
        ServerWebExchange swe = exchange.getExchange();
        String path = swe.getRequest().getPath().value();
        String method = swe.getRequest().getMethod().name();

        if (isJwksConnectivityFailure(ex)) {
            logger.logJwksUnreachable(props.jwksUri(), path);
            return writeError(swe, HttpStatus.SERVICE_UNAVAILABLE);
        }

        String reason = ex.getMessage();
        logger.logTokenValidationFailure(reason, path, method);
        swe.getResponse().getHeaders()
           .set(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return writeError(swe, HttpStatus.UNAUTHORIZED);
    }

    private boolean isJwksConnectivityFailure(AuthenticationException ex) {
        return ex.getCause() instanceof JOSEException
            && ex.getMessage() != null
            && ex.getMessage().contains("unreachable");
    }

    private Mono<Void> writeError(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }
}
```

### `CognitoAccessDeniedHandler`

Handles 403 responses and logs the authorization failure.

```java
@Component
public class CognitoAccessDeniedHandler implements ServerAccessDeniedHandler {

    private final SecurityEventLogger logger;

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, AccessDeniedException ex) {
        ServerHttpRequest req = exchange.getRequest();
        String path = req.getPath().value();
        String method = req.getMethod().name();

        return ReactiveSecurityContextHolder.getContext()
            .map(SecurityContext::getAuthentication)
            .doOnNext(auth -> {
                String sub = auth != null ? auth.getName() : "unknown";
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
        // Extract required roles from exception if available; otherwise empty
        return Collections.emptyList();
    }
}
```

---

## Data Models

### `Caller` (Principal)

Represented as a `JwtAuthenticationToken` in the security context. Consumers access it via `ReactiveSecurityContextHolder`.

| Field | Source | Type | Notes |
|---|---|---|---|
| `name` (principal identifier) | `sub` JWT claim | `String` | Used as the caller ID in all log entries |
| `authorities` | `cognito:groups` → group→role map | `Collection<GrantedAuthority>` | e.g. `ROLE_ADMIN`, `ROLE_USER` |
| `credentials` | The raw `Jwt` object | `Jwt` | Available for controllers needing raw claims |
| `details` | `sub` claim value | `String` | Spring sets `details` = `getName()` by default |

Controllers and services retrieve the caller as:

```java
ReactiveSecurityContextHolder.getContext()
    .map(ctx -> (JwtAuthenticationToken) ctx.getAuthentication())
```

### Configuration Schema

Full `application.yaml` schema with all supported properties:

```yaml
cognito:
  region: us-east-1                        # Required. AWS region of the User Pool.
  user-pool-id: us-east-1_XXXXXXXXX        # Required. Cognito User Pool ID.
  allowed-client-ids:                      # Required. 1–10 Cognito App Client IDs.
    - abc123clientid
    - def456clientid
  group-role-mappings:                     # Optional. Cognito group → application role.
    admins: ADMIN                          #   Members of "admins" group → ROLE_ADMIN
    users: USER                            #   Members of "users" group → ROLE_USER
  jwks-cache:
    ttl-minutes: 60                        # Optional. Default: 60. Range: 1–1440.

app:
  security:
    public-paths:                          # Paths accessible without authentication.
      - /actuator/health
      - /v3/api-docs/**
    admin-paths:                           # Paths requiring ROLE_ADMIN.
      - /admin/**
```

### Environment Variable Overrides

Spring Boot maps `cognito.user-pool-id` → `COGNITO_USER_POOL_ID`. All properties are overridable:

| `application.yaml` key | Environment variable |
|---|---|
| `cognito.region` | `COGNITO_REGION` |
| `cognito.user-pool-id` | `COGNITO_USER_POOL_ID` |
| `cognito.allowed-client-ids[0]` | `COGNITO_ALLOWED_CLIENT_IDS_0` |
| `cognito.jwks-cache.ttl-minutes` | `COGNITO_JWKS_CACHE_TTL_MINUTES` |
| `cognito.group-role-mappings.admins` | `COGNITO_GROUP_ROLE_MAPPINGS_ADMINS` |

### JWT Token Structure (Cognito Access Token)

Relevant claims extracted during validation:

| Claim | Type | Validator / Consumer |
|---|---|---|
| `kid` (header) | `String` | nimbus JWKS key selector |
| `iss` | `String` | `JwtIssuerValidator` |
| `client_id` | `String` | `CognitoAudienceValidator` |
| `aud` | `String[]` | `CognitoAudienceValidator` |
| `exp` | `NumericDate` | `JwtTimestampValidator` |
| `sub` | `String` | Principal identifier; `SubClaimValidator`; logged at DEBUG |
| `cognito:groups` | `String[]` | `CognitoJwtAuthenticationConverter` → `GroupRoleMapper` |

### JWKS Cache State

| State | Trigger | Resolution |
|---|---|---|
| Cache populated | Startup first request | Fetch from JWKS URI; cache for TTL |
| Cache hit | `kid` found in cache and TTL not expired | Validate with cached key |
| Cache miss — unknown `kid` | `kid` not in cache (key rotation) | Re-fetch JWKS; validate with new key |
| Cache stale | TTL expired | Background or on-demand re-fetch |
| JWKS unreachable | Network error during fetch | 503 returned; ERROR logged |

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

**Property Reflection:** Before listing properties, I review the prework for redundancy:
- 1.3 (invalid bearer header → 401) and 1.5 (invalid token on public endpoint → proceed) cover related input spaces but test different behaviors (protected vs. public path). Both are retained.
- 2.2 (valid signature → success) and 2.4 (expired exp → 401) and 2.5 (wrong iss → 401) and 2.6 (wrong aud → 401) are all claims-validation properties. They share the pattern "for any token where claim X is wrong, validation fails." These can be combined into a single comprehensive claims-validation property.
- 3.1 (sub extraction) is a special case of 8.1 (round-trip correctness). 3.1 is subsumed by 8.1 for the sub claim specifically, but 3.1 also tests the security context population which 8.1 does not. Both are retained.
- 3.2 (group→role mapping) and 4.2 (role set authorization) are independent properties covering different components. Both retained.
- 4.5 (ADMIN > USER hierarchy) is an independent property of the role hierarchy — retained.
- 7.1 through 7.4 (logging properties) are independent coverage areas — retained but the log-content properties (7.1, 7.4) are combined into one "correct log content" property.
- 8.1 (round-trip) and 8.2 (malformed segment error) are distinct: one is a success-path property, the other an error-path property. Both retained.
- 1.1 (extraction) and 8.1 (round-trip) overlap in that 8.1 implies correct parsing but 1.1 specifically tests the header extraction step. Both are retained as they cover different code paths.

After reflection, the consolidated set is below.

---

### Property 1: Bearer Token Extraction Correctness

*For any* non-empty token string `t`, when `t` is wrapped in the `Authorization: Bearer <t>` header and submitted to the security filter, the value extracted and forwarded to the token validator SHALL equal `t` exactly.

**Validates: Requirements 1.1**

---

### Property 2: Malformed Bearer Header Rejection

*For any* string that is either (a) not prefixed with `"Bearer "`, or (b) prefixed with `"Bearer "` but followed by only whitespace or an empty string, submitting that string as the `Authorization` header to a protected endpoint SHALL result in HTTP 401 with a `WWW-Authenticate: Bearer` response header.

**Validates: Requirements 1.3**

---

### Property 3: Invalid Token Passthrough on Public Endpoints

*For any* string that fails token validation (malformed, expired, wrong issuer, wrong audience), submitting it as the `Authorization` header to a public endpoint SHALL result in the request proceeding (not returning HTTP 401) and the security context SHALL contain no authenticated principal.

**Validates: Requirements 1.5**

---

### Property 4: JWT Claims Validation Correctness

*For any* JWT that violates exactly one of the following validation rules — (a) signature invalid, (b) `exp` is in the past, (c) `iss` does not equal the configured issuer URI, (d) neither `client_id` nor `aud` matches any configured allowed client ID — submitting that token to a protected endpoint SHALL result in HTTP 401.

Conversely, *for any* JWT where all four of those conditions are satisfied (plus `sub` is present), the token validator SHALL return a successful claims set.

**Validates: Requirements 2.2, 2.3, 2.4, 2.5, 2.6, 2.7**

---

### Property 5: Claims Round-Trip Correctness

*For any* map of claim name → value pairs that constitute a well-formed JWT payload, serializing those claims into a JWT and then parsing the JWT with the `Token_Validator` SHALL yield a claims set that contains the same claim names, same claim values, and same value types as the original map. Furthermore, parsing the same token string twice SHALL produce identical results (idempotence of parsing).

**Validates: Requirements 8.1**

---

### Property 6: Malformed Segment Error Identification

*For any* JWT string where one of the three dot-separated segments (header, payload, or signature) is replaced with an invalid base64url string, the `Token_Validator` SHALL return a parse error that identifies which segment was malformed, and the security filter SHALL return HTTP 401.

**Validates: Requirements 8.2**

---

### Property 7: Group-to-Role Mapping Correctness

*For any* list of Cognito group names `G` and *for any* configured group→role mapping `M`, the `GroupRoleMapper.toAuthorities(G)` method SHALL return a collection of authorities whose role names are exactly `{ M[g] | g ∈ G, g ∈ keys(M) }` — that is, the image of the intersection of `G` with the configured group names, with no additional authorities and no missing authorities. Groups not present in `M` SHALL be silently omitted, including when `G` is null, empty, or consists entirely of unmapped group names.

**Validates: Requirements 3.2, 3.3, 8.3**

---

### Property 8: Principal Sub Extraction

*For any* valid JWT containing a `sub` claim with value `s`, after successful token validation the `ReactiveSecurityContextHolder` SHALL contain a `JwtAuthenticationToken` whose `getName()` returns `s`.

**Validates: Requirements 3.1**

---

### Property 9: Role Authorization Enforcement

*For any* authenticated caller with role set `R` and *for any* endpoint requiring role set `Q`, if `R ∩ effective(Q)` is empty (where `effective(Q)` expands `Q` according to the role hierarchy), the security filter SHALL return HTTP 403. If `R ∩ effective(Q)` is non-empty, the filter SHALL permit the request.

**Validates: Requirements 4.2, 4.3, 4.4**

---

### Property 10: Role Hierarchy (ADMIN > USER)

*For any* authenticated caller holding `ROLE_ADMIN`, the security filter SHALL permit access to endpoints configured to require `ROLE_USER`, in addition to endpoints requiring `ROLE_ADMIN`. A caller holding only `ROLE_USER` SHALL NOT be permitted access to endpoints requiring only `ROLE_ADMIN`.

**Validates: Requirements 4.5**

---

### Property 11: Log Content Invariant

*For any* security event (token validation failure, authorization failure, or JWKS error) that produces a log entry, the log entry SHALL contain the `sub` claim value (when available), the request path, and the HTTP method. The log entry SHALL NOT contain any other JWT claim value — specifically, it shall not contain the literal token string, nor any value drawn from claims such as `email`, `phone_number`, `name`, or `cognito:username`.

**Validates: Requirements 7.1, 7.2, 7.3, 7.4**

---

### Property 12: JWKS Cache Miss Triggers Re-fetch

*For any* token whose `kid` value does not appear in the current in-memory JWKS cache, the `Token_Validator` SHALL issue a network request to the JWKS endpoint before making a final accept/reject decision on the token.

**Validates: Requirements 6.2, 6.3, 6.4**

---

## Error Handling

### Error Response Table

| Scenario | HTTP Status | Response Header | Log Level |
|---|---|---|---|
| Missing `Authorization` header on protected endpoint | 401 | `WWW-Authenticate: Bearer` | WARN |
| Malformed `Authorization` header (not `Bearer <token>`) | 401 | `WWW-Authenticate: Bearer` | WARN |
| Signature verification failure | 401 | `WWW-Authenticate: Bearer` | WARN |
| Expired token (`exp` in past) | 401 | `WWW-Authenticate: Bearer` | WARN |
| Wrong issuer (`iss` mismatch) | 401 | `WWW-Authenticate: Bearer` | WARN |
| Wrong audience/client_id | 401 | `WWW-Authenticate: Bearer` | WARN |
| Missing `sub` claim | 401 | `WWW-Authenticate: Bearer` | WARN |
| Malformed JWT structure | 401 | `WWW-Authenticate: Bearer` | WARN |
| Unknown `kid` after re-fetch | 401 | `WWW-Authenticate: Bearer` | WARN |
| JWKS endpoint unreachable | 503 | — | ERROR |
| Insufficient role for endpoint | 403 | — | WARN |
| Invalid token on public endpoint | 200 (request proceeds) | — | — |
| Missing config at startup | Application fails to start | — | ERROR |

### Startup Failure

Bean Validation on `CognitoProperties` via `@Validated` + `@NotBlank` / `@NotEmpty` causes Spring Boot to throw a `BindException` during context refresh. The default Spring Boot error reporter displays a message of the form:

```
Field error in object 'cognito' on field 'region': rejected value [null];
  codes [...]; default message [must not be blank]
```

No custom failure code is required.

### JWKS Connectivity Error Detection

`NimbusReactiveJwtDecoder` wraps JWKS fetch errors in a `JwtException` with a cause of type `JOSEException`. The `CognitoAuthFailureHandler` inspects the exception cause chain to distinguish connectivity failures (→ 503) from cryptographic validation failures (→ 401).

### Reactive Error Propagation

All error paths use `Mono.error(...)` or operator-level error signaling (`onErrorMap`, `onErrorResume`). The Spring Security `AuthenticationWebFilter` and `ExceptionTranslationWebFilter` intercept `AuthenticationException` and `AccessDeniedException` respectively and delegate to the registered handlers. No blocking calls are used in any code path.

---

## Testing Strategy

### Dependency Addition

Add to `api/build.gradle`:

```groovy
dependencies {
    // ... existing dependencies ...
    implementation 'org.springframework.boot:spring-boot-starter-oauth2-resource-server'

    // Property-based testing
    testImplementation 'net.jqwik:jqwik:1.9.3'
    testImplementation 'net.jqwik:jqwik-spring:0.14.0'
}
```

`spring-boot-starter-oauth2-resource-server` transitively pulls in `spring-security-oauth2-resource-server`, `spring-security-oauth2-jose`, and `nimbus-jose-jwt`.

Add to `gradle/libs.versions.toml`:

```toml
[versions]
jqwik = "1.9.3"
jqwik-spring = "0.14.0"

[libraries]
jqwik = { module = "net.jqwik:jqwik", version.ref = "jqwik" }
jqwik-spring = { module = "net.jqwik:jqwik-spring", version.ref = "jqwik-spring" }
```

### Dual Testing Approach

**Unit tests (JUnit 5 + Spring Boot Test + Mockito)** cover:
- Specific concrete scenarios (no header → 401, valid token → 200, specific claim combinations)
- Integration points between components (e.g., `SecurityConfig` wiring)
- Infrastructure error cases (JWKS unreachable → 503)
- Startup failure on missing configuration

**Property-based tests (jqwik)** cover:
- Universal properties that must hold for all valid inputs
- Each property test runs a minimum of 100 iterations
- Each property-based test is tagged with a comment in the format:
  `// Feature: cognito-access-management, Property N: <property text>`

### Test Classes

| Test class | Type | Covers |
|---|---|---|
| `BearerTokenExtractionTest` | PBT | Properties 1, 2, 3 |
| `JwtClaimsValidationTest` | PBT | Property 4 |
| `ClaimsRoundTripTest` | PBT | Property 5 |
| `MalformedJwtTest` | PBT | Property 6 |
| `GroupRoleMapperTest` | PBT | Property 7 |
| `PrincipalExtractionTest` | PBT | Property 8 |
| `RoleAuthorizationTest` | PBT | Properties 9, 10 |
| `SecurityEventLoggerTest` | PBT | Property 11 |
| `JwksCacheTest` | PBT | Property 12 |
| `CognitoPropertiesValidationTest` | Unit | Req 5.1, 5.2, 5.3, 5.4 |
| `SecurityConfigIntegrationTest` | Integration | End-to-end filter chain wiring |

### Example: Property-based test for Group-to-Role Mapping (Property 7)

```java
@ExtendWith(JqwikSpringExtension.class)
class GroupRoleMapperTest {

    // Feature: cognito-access-management, Property 7: Group-to-Role Mapping Correctness

    @Property(tries = 200)
    void mappingReturnsExactIntersection(
        @ForAll @Size(max = 20) List<@AlphaChars @StringLength(min = 1, max = 20) String> groups,
        @ForAll @Size(max = 10) Map<
            @AlphaChars @StringLength(min = 1, max = 20) String,
            @AlphaChars @StringLength(min = 1, max = 10) String
        > mappingConfig
    ) {
        CognitoProperties props = buildProps(mappingConfig);
        GroupRoleMapper mapper = new GroupRoleMapper(props);

        Collection<GrantedAuthority> result = mapper.toAuthorities(groups);

        Set<String> expected = groups.stream()
            .filter(mappingConfig::containsKey)
            .map(g -> "ROLE_" + mappingConfig.get(g))
            .collect(Collectors.toSet());

        Set<String> actual = result.stream()
            .map(GrantedAuthority::getAuthority)
            .collect(Collectors.toSet());

        assertThat(actual).isEqualTo(expected);
    }

    @Property(tries = 100)
    void nullOrEmptyGroupsReturnsEmptyAuthorities(
        @ForAll @Nullable List<String> nullOrEmpty
    ) {
        Assume.that(nullOrEmpty == null || nullOrEmpty.isEmpty());
        GroupRoleMapper mapper = new GroupRoleMapper(buildProps(Map.of("admins", "ADMIN")));
        assertThat(mapper.toAuthorities(nullOrEmpty)).isEmpty();
    }
}
```

### Example: Property-based test for Claims Round-Trip (Property 5)

```java
class ClaimsRoundTripTest {

    // Feature: cognito-access-management, Property 5: Claims Round-Trip Correctness

    @Property(tries = 200)
    void claimsRoundTripPreservesAllValues(
        @ForAll("validClaimsMaps") Map<String, Object> claims
    ) throws Exception {
        // Build a signed JWT with the given claims using a test RSA key
        SignedJWT jwt = buildSignedJwt(claims, testRsaKey());
        String tokenString = jwt.serialize();

        // Parse twice and compare
        JWTClaimsSet parsed1 = SignedJWT.parse(tokenString).getJWTClaimsSet();
        JWTClaimsSet parsed2 = SignedJWT.parse(tokenString).getJWTClaimsSet();

        // All original claim names and values present
        for (Map.Entry<String, Object> entry : claims.entrySet()) {
            assertThat(parsed1.getClaim(entry.getKey())).isEqualTo(entry.getValue());
        }
        // Idempotence: both parses produce identical results
        assertThat(parsed1.toJSONObject()).isEqualTo(parsed2.toJSONObject());
    }
}
```

### Integration Test Approach

`SecurityConfigIntegrationTest` uses `@SpringBootTest(webEnvironment = RANDOM_PORT)` with `@MockBean ReactiveJwtDecoder` to test the full filter chain wiring without a real Cognito connection. The mock decoder returns pre-built `Jwt` objects for specific token strings, allowing end-to-end tests of the 401/403/200 response paths, the security context population, and the correct log output.
