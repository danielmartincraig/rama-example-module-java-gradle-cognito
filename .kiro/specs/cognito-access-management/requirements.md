# Requirements Document

## Introduction

This feature integrates AWS Cognito as the identity and access management provider for the Spring Boot API (`com.example.api`). The API is a reactive application built on Spring WebFlux with Spring Security already present. The integration will validate JWT access tokens issued by an AWS Cognito User Pool on each incoming HTTP request, extract the caller's identity and group memberships, and enforce role-based access control on API endpoints. Configuration will be externalized so the same artifact can target different Cognito pools per environment.

---

## Glossary

- **API**: The Spring Boot WebFlux application in the `api/` module (`com.example.api`).
- **Cognito**: AWS Cognito User Pool acting as the OAuth 2.0 / OIDC authorization server.
- **Access_Token**: A JWT issued by Cognito that a client includes in an HTTP request as a Bearer token.
- **Token_Validator**: The component within the API responsible for verifying the signature, issuer, audience, and expiry of an Access_Token.
- **Security_Filter**: The Spring Security reactive filter chain component that intercepts incoming requests and enforces authentication and authorization policy.
- **Caller**: An authenticated principal whose identity has been established from a validated Access_Token.
- **Role**: A coarse-grained permission label derived from a Cognito group membership (e.g., `ADMIN`, `USER`).
- **JWKS_Endpoint**: The Cognito-hosted URL that publishes the public keys used to verify Access_Token signatures.
- **Protected_Endpoint**: Any API route that requires a valid Access_Token to access.
- **Public_Endpoint**: Any API route that is explicitly configured to be accessible without authentication.
- **Configuration**: Externalized settings (Cognito pool region, pool ID, client IDs, role mappings) supplied via `application.yaml` or environment variables.

---

## Requirements

### Requirement 1: Bearer Token Extraction

**User Story:** As an API consumer, I want to present my Cognito-issued Access_Token in the `Authorization` header, so that the API can identify and authenticate me.

#### Acceptance Criteria

1. WHEN a request arrives with an `Authorization` header of the form `Bearer <token>` where `<token>` is a non-empty string, THE Security_Filter SHALL extract the token value and forward it to the Token_Validator.
2. WHEN a request arrives at a Protected_Endpoint without an `Authorization` header, THE Security_Filter SHALL reject the request with HTTP 401 and include a `WWW-Authenticate: Bearer` response header.
3. WHEN a request arrives at a Protected_Endpoint with an `Authorization` header that does not begin with `Bearer `, or where the value after `Bearer ` is empty, THE Security_Filter SHALL reject the request with HTTP 401 and include a `WWW-Authenticate: Bearer` response header.
4. WHEN a request arrives at a Public_Endpoint without an `Authorization` header, THE Security_Filter SHALL allow the request to proceed without authentication.
5. WHEN a request arrives at a Public_Endpoint with an `Authorization` header, THE Security_Filter SHALL attempt token extraction and validation; IF the token is valid the Caller principal SHALL be populated; IF the token is invalid the request SHALL still proceed (the invalid header SHALL be ignored) and no Caller principal SHALL be set.

---

### Requirement 2: JWT Signature and Claims Validation

**User Story:** As a system operator, I want every Access_Token to be cryptographically verified against the Cognito User Pool's public keys, so that forged or tampered tokens are rejected.

#### Acceptance Criteria

1. WHEN a Bearer token is presented, THE Token_Validator SHALL retrieve the public key from the JWKS_Endpoint whose `kid` matches the `kid` in the token header.
2. WHEN a Bearer token is presented, THE Token_Validator SHALL verify the token's signature using the public key identified by the matching `kid`.
3. IF the token's signature verification fails, THE Token_Validator SHALL reject the token and the Security_Filter SHALL return HTTP 401.
4. WHEN a Bearer token has an expired `exp` claim, THE Token_Validator SHALL reject the token and the Security_Filter SHALL return HTTP 401.
5. WHEN a Bearer token's `iss` claim does not match the configured Cognito User Pool issuer URL, THE Token_Validator SHALL reject the token and the Security_Filter SHALL return HTTP 401.
6. WHEN a Bearer token's `aud` or `client_id` claim does not match any configured allowed client ID, THE Token_Validator SHALL reject the token and the Security_Filter SHALL return HTTP 401.
7. WHEN a Bearer token passes all validation checks (criteria 2–6), THE Token_Validator SHALL return a validated claims set to the Security_Filter.
8. WHEN the JWKS_Endpoint is unreachable during token validation, THE Token_Validator SHALL return a service-unavailable error and the Security_Filter SHALL return HTTP 503.

---

### Requirement 3: Principal and Role Extraction

**User Story:** As a developer, I want the authenticated caller's identity and Cognito group memberships to be available within the request context, so that I can implement authorization logic in controllers and services.

#### Acceptance Criteria

1. WHEN a token is successfully validated and the token contains a `sub` claim, THE Security_Filter SHALL populate the reactive security context with a `Caller` principal using the `sub` claim value as the caller identifier.
2. WHEN a validated token contains a `cognito:groups` claim, THE Security_Filter SHALL map each listed Cognito group that has a configured Role mapping to its corresponding Role and attach all resolved Roles to the Caller principal; Cognito groups with no configured mapping SHALL be silently ignored.
3. WHEN a validated token does not contain a `cognito:groups` claim, THE Security_Filter SHALL assign the Caller principal no Roles.
4. WHILE a request is being processed, THE Security_Filter SHALL make the Caller principal accessible via the Spring Security `ReactiveSecurityContextHolder` for the duration of that request.
5. WHEN a validated token does not contain a `sub` claim, THE Token_Validator SHALL reject the token and the Security_Filter SHALL return HTTP 401.

---

### Requirement 4: Role-Based Access Control on Endpoints

**User Story:** As a system operator, I want to restrict certain API endpoints to callers holding specific Roles, so that only authorized users can perform sensitive operations.

#### Acceptance Criteria

1. WHEN a request arrives at a Protected_Endpoint from a caller with no valid Access_Token, THE Security_Filter SHALL return HTTP 401 before evaluating any role requirements.
2. IF a Caller's set of Roles does not include any Role required by the Protected_Endpoint, THE Security_Filter SHALL deny access and return HTTP 403.
3. WHEN a Caller holds the `ADMIN` Role, THE Security_Filter SHALL permit access to endpoints configured to require the `ADMIN` Role.
4. WHEN a Caller holds the `USER` Role, THE Security_Filter SHALL permit access to endpoints configured to require the `USER` Role.
5. THE Security_Filter SHALL apply the role hierarchy ADMIN > USER, such that a Caller holding the `ADMIN` Role is also permitted access to endpoints that require only the `USER` Role.
6. WHERE no role restriction is configured for a Protected_Endpoint, THE Security_Filter SHALL permit access to any authenticated Caller regardless of Role.
7. WHERE an endpoint has an empty set of configured required Roles, THE Security_Filter SHALL treat that endpoint as having no role restriction and permit access to any authenticated Caller.

---

### Requirement 5: Externalized Configuration

**User Story:** As a DevOps engineer, I want all Cognito-specific settings to be externalized in `application.yaml` or environment variables, so that the same build artifact can be deployed to multiple environments without code changes.

#### Acceptance Criteria

1. THE Configuration SHALL require the Cognito User Pool region, the User Pool ID, and between 1 and 10 allowed client IDs; the Cognito group-to-Role mapping is optional and defaults to an empty map.
2. WHEN any required Cognito configuration property (region, pool ID, or client IDs) is absent at startup, THE API SHALL fail to start and SHALL log an error message that identifies the name of the missing property.
3. THE Configuration SHALL support an optional mapping of Cognito group names to application Role names as a key-value list in `application.yaml`; zero mapping entries is valid and results in all Cognito groups being ignored during role extraction.
4. WHERE an environment variable whose name is derived from the configuration property path by converting the path to uppercase and replacing dots and hyphens with underscores (e.g., `cognito.user-pool-id` → `COGNITO_USER_POOL_ID`) is set, THE API SHALL use the environment variable value in preference to the corresponding value in `application.yaml`.

---

### Requirement 6: JWKS Key Caching and Rotation

**User Story:** As a system operator, I want the API to cache Cognito's public keys and refresh them when a token references an unknown key, so that the API remains functional after a Cognito key rotation without requiring a restart.

#### Acceptance Criteria

1. THE Token_Validator SHALL cache fetched public keys in memory for a configurable TTL duration; the default TTL SHALL be 60 minutes and the configurable range SHALL be 1 minute to 1440 minutes (24 hours).
2. WHEN a token presents a `kid` (key ID) that is not present in the current cache, THE Token_Validator SHALL re-fetch the JWKS_Endpoint before rejecting the token.
3. WHEN a re-fetch of the JWKS_Endpoint resolves the missing `kid`, THE Token_Validator SHALL validate the token using the newly fetched key.
4. WHEN a re-fetch of the JWKS_Endpoint does not resolve the missing `kid`, THE Token_Validator SHALL reject the token and the Security_Filter SHALL return HTTP 401.
5. WHEN the JWKS_Endpoint is unreachable during a cache re-fetch triggered by an unknown `kid`, THE Token_Validator SHALL return a service-unavailable error and the Security_Filter SHALL return HTTP 503.

---

### Requirement 7: Security Event Logging

**User Story:** As a security engineer, I want authentication and authorization failures to be logged with enough context to investigate incidents, so that I can audit access attempts and detect anomalous behaviour.

#### Acceptance Criteria

1. WHEN a token validation failure occurs for any of the rejection reasons defined in Requirement 2 (criteria 3–6), THE API SHALL log the specific failure reason, the request path, and the HTTP method at WARN level; the log entry SHALL NOT include the token string value.
2. WHEN an authorization failure occurs (HTTP 403), THE API SHALL log the Caller's `sub` identifier, the required Role(s) for the endpoint, the request path, and the HTTP method at WARN level.
3. WHEN a token is successfully validated, THE API SHALL log the Caller's `sub` identifier and the request path at DEBUG level.
4. THE API SHALL NOT include any JWT claim value in log entries other than the `sub` claim value; all other claim values (including but not limited to `email`, `phone_number`, `name`, and `cognito:username`) SHALL be excluded from all log entries.
5. WHEN the JWKS_Endpoint is unreachable during token validation or cache re-fetch, THE API SHALL log the unreachable endpoint URL and the request path at ERROR level.

---

### Requirement 8: Token Validation Round-Trip Correctness

**User Story:** As a developer, I want the token parsing and claims extraction logic to be verifiably correct for any well-formed JWT, so that edge cases in token structure do not cause silent misclassification.

#### Acceptance Criteria

1. THE Token_Validator SHALL parse any well-formed JWT such that the extracted claims set contains the same claim names, the same claim values, and the same value types as the original token's payload; for any such token, extracting the claims set twice from the same token string SHALL produce identical results.
2. WHEN a JWT with a malformed header, payload, or signature segment is presented, THE Token_Validator SHALL return a parse error that identifies which segment (header, payload, or signature) is malformed, and the Security_Filter SHALL return HTTP 401.
3. WHEN a JWT contains a `cognito:groups` claim with an empty list, THE Security_Filter SHALL assign the Caller no Roles.
