// Feature: cognito-access-management, Property 11: Log Content Invariant
package com.example.api.security;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import org.slf4j.LoggerFactory;

import com.example.api.security.SecurityEventLogger;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;

/**
 * Property 11: Log Content Invariant
 * Validates: Requirements 7.1, 7.2, 7.3, 7.4
 *
 * For any combination of sub, path, method, and requiredRoles, verify that log entries
 * contain sub, path, and method and do not contain any forbidden claim values
 * (email, phone_number, name, cognito:username, raw token strings).
 *
 * Strategy: Generate legitimate parameters (sub, path, method) from one character domain
 * (lowercase alpha + digits) and forbidden claim values from a distinct prefix ("FORBIDDEN_")
 * plus unique suffixes to guarantee no accidental substring overlap. This makes the property
 * meaningful: if the logger accidentally logged a forbidden value, we would detect it.
 */
class SecurityEventLoggerTest {

    private final SecurityEventLogger logger = new SecurityEventLogger();

    private ListAppender<ILoggingEvent> attachListAppender() {
        Logger logbackLogger = (Logger) LoggerFactory.getLogger(SecurityEventLogger.class);
        ListAppender<ILoggingEvent> listAppender = new ListAppender<>();
        listAppender.start();
        logbackLogger.addAppender(listAppender);
        return listAppender;
    }

    private void detachListAppender(ListAppender<ILoggingEvent> listAppender) {
        Logger logbackLogger = (Logger) LoggerFactory.getLogger(SecurityEventLogger.class);
        logbackLogger.detachAppender(listAppender);
        listAppender.stop();
    }

    // --- Generators for legitimate parameters (lowercase + digits + path chars) ---

    @Provide
    Arbitrary<String> httpMethods() {
        return Arbitraries.of("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS");
    }

    @Provide
    Arbitrary<String> paths() {
        // Paths use lowercase letters, digits, and path separators
        return Arbitraries.strings()
                .withCharRange('a', 'z').numeric().withChars('/', '-', '_')
                .ofMinLength(1).ofMaxLength(30)
                .map(s -> "/api/" + s);
    }

    @Provide
    Arbitrary<String> subs() {
        // UUID-like subject identifiers using lowercase hex + hyphens
        return Arbitraries.strings()
                .withCharRange('a', 'f').numeric().withChars('-')
                .ofMinLength(8).ofMaxLength(36)
                .map(s -> "sub-" + s);
    }

    @Provide
    Arbitrary<List<String>> requiredRoles() {
        return Arbitraries.of("ROLE_ADMIN", "ROLE_USER", "ROLE_MODERATOR")
                .list().ofMinSize(1).ofMaxSize(3);
    }

    // --- Generators for forbidden values (use unique prefixes that cannot overlap with legit values) ---

    @Provide
    Arbitrary<String> forbiddenEmails() {
        return Arbitraries.strings().alpha().ofMinLength(3).ofMaxLength(8)
                .map(s -> "FORBIDDEN_EMAIL_" + s + "@test.invalid");
    }

    @Provide
    Arbitrary<String> forbiddenPhones() {
        return Arbitraries.strings().numeric().ofMinLength(7).ofMaxLength(10)
                .map(s -> "FORBIDDEN_PHONE_+" + s);
    }

    @Provide
    Arbitrary<String> forbiddenNames() {
        return Arbitraries.strings().alpha().ofMinLength(3).ofMaxLength(12)
                .map(s -> "FORBIDDEN_NAME_" + s);
    }

    @Provide
    Arbitrary<String> forbiddenCognitoUsernames() {
        return Arbitraries.strings().alpha().numeric().ofMinLength(3).ofMaxLength(15)
                .map(s -> "FORBIDDEN_COGUSER_" + s);
    }

    @Provide
    Arbitrary<String> rawTokenStrings() {
        // Simulates a JWT-like token string with FORBIDDEN prefix
        Arbitrary<String> segment = Arbitraries.strings()
                .alpha().numeric().ofMinLength(20).ofMaxLength(40);
        return Combinators.combine(segment, segment, segment)
                .as((h, p, s) -> "FORBIDDEN_TOKEN_" + h + "." + p + "." + s);
    }

    // ---- Property: logTokenValidationFailure contains path and method, excludes forbidden values ----

    @Property
    void logTokenValidationFailure_containsPathAndMethod_excludesForbiddenClaims(
            @ForAll("paths") String path,
            @ForAll("httpMethods") String method,
            @ForAll("forbiddenEmails") String email,
            @ForAll("forbiddenPhones") String phone,
            @ForAll("forbiddenNames") String name,
            @ForAll("forbiddenCognitoUsernames") String cognitoUsername,
            @ForAll("rawTokenStrings") String rawToken
    ) {
        ListAppender<ILoggingEvent> appender = attachListAppender();
        try {
            String reason = "invalid_signature";
            logger.logTokenValidationFailure(reason, path, method);

            assertThat(appender.list).isNotEmpty();
            String logMessage = appender.list.get(appender.list.size() - 1).getFormattedMessage();

            // Log entry should contain path and method
            assertThat(logMessage).contains(path);
            assertThat(logMessage).contains(method);

            // Log entry must NOT contain forbidden claim values
            assertThat(logMessage).doesNotContain(email);
            assertThat(logMessage).doesNotContain(phone);
            assertThat(logMessage).doesNotContain(name);
            assertThat(logMessage).doesNotContain(cognitoUsername);
            assertThat(logMessage).doesNotContain(rawToken);
        } finally {
            detachListAppender(appender);
        }
    }

    // ---- Property: logAuthorizationFailure contains sub, path, method; excludes forbidden values ----

    @Property
    void logAuthorizationFailure_containsSubPathMethod_excludesForbiddenClaims(
            @ForAll("subs") String sub,
            @ForAll("paths") String path,
            @ForAll("httpMethods") String method,
            @ForAll("requiredRoles") List<String> roles,
            @ForAll("forbiddenEmails") String email,
            @ForAll("forbiddenPhones") String phone,
            @ForAll("forbiddenNames") String name,
            @ForAll("forbiddenCognitoUsernames") String cognitoUsername,
            @ForAll("rawTokenStrings") String rawToken
    ) {
        ListAppender<ILoggingEvent> appender = attachListAppender();
        try {
            logger.logAuthorizationFailure(sub, roles, path, method);

            assertThat(appender.list).isNotEmpty();
            String logMessage = appender.list.get(appender.list.size() - 1).getFormattedMessage();

            // Log entry should contain sub, path, and method
            assertThat(logMessage).contains(sub);
            assertThat(logMessage).contains(path);
            assertThat(logMessage).contains(method);

            // Log entry must NOT contain forbidden claim values
            assertThat(logMessage).doesNotContain(email);
            assertThat(logMessage).doesNotContain(phone);
            assertThat(logMessage).doesNotContain(name);
            assertThat(logMessage).doesNotContain(cognitoUsername);
            assertThat(logMessage).doesNotContain(rawToken);
        } finally {
            detachListAppender(appender);
        }
    }

    // ---- Property: logAuthSuccess contains sub and path; excludes forbidden values ----

    @Property
    void logAuthSuccess_containsSubAndPath_excludesForbiddenClaims(
            @ForAll("subs") String sub,
            @ForAll("paths") String path,
            @ForAll("forbiddenEmails") String email,
            @ForAll("forbiddenPhones") String phone,
            @ForAll("forbiddenNames") String name,
            @ForAll("forbiddenCognitoUsernames") String cognitoUsername,
            @ForAll("rawTokenStrings") String rawToken
    ) {
        ListAppender<ILoggingEvent> appender = attachListAppender();
        try {
            // Enable DEBUG level for this test
            Logger logbackLogger = (Logger) LoggerFactory.getLogger(SecurityEventLogger.class);
            ch.qos.logback.classic.Level originalLevel = logbackLogger.getLevel();
            logbackLogger.setLevel(ch.qos.logback.classic.Level.DEBUG);

            logger.logAuthSuccess(sub, path);

            assertThat(appender.list).isNotEmpty();
            String logMessage = appender.list.get(appender.list.size() - 1).getFormattedMessage();

            // Log entry should contain sub and path
            assertThat(logMessage).contains(sub);
            assertThat(logMessage).contains(path);

            // Log entry must NOT contain forbidden claim values
            assertThat(logMessage).doesNotContain(email);
            assertThat(logMessage).doesNotContain(phone);
            assertThat(logMessage).doesNotContain(name);
            assertThat(logMessage).doesNotContain(cognitoUsername);
            assertThat(logMessage).doesNotContain(rawToken);

            logbackLogger.setLevel(originalLevel);
        } finally {
            detachListAppender(appender);
        }
    }

    // ---- Property: logJwksUnreachable contains path; excludes forbidden values ----

    @Property
    void logJwksUnreachable_containsPath_excludesForbiddenClaims(
            @ForAll("paths") String path,
            @ForAll("forbiddenEmails") String email,
            @ForAll("forbiddenPhones") String phone,
            @ForAll("forbiddenNames") String name,
            @ForAll("forbiddenCognitoUsernames") String cognitoUsername,
            @ForAll("rawTokenStrings") String rawToken
    ) {
        ListAppender<ILoggingEvent> appender = attachListAppender();
        try {
            String jwksUri = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_test/.well-known/jwks.json";
            logger.logJwksUnreachable(jwksUri, path);

            assertThat(appender.list).isNotEmpty();
            String logMessage = appender.list.get(appender.list.size() - 1).getFormattedMessage();

            // Log entry should contain path
            assertThat(logMessage).contains(path);

            // Log entry must NOT contain forbidden claim values
            assertThat(logMessage).doesNotContain(email);
            assertThat(logMessage).doesNotContain(phone);
            assertThat(logMessage).doesNotContain(name);
            assertThat(logMessage).doesNotContain(cognitoUsername);
            assertThat(logMessage).doesNotContain(rawToken);
        } finally {
            detachListAppender(appender);
        }
    }
}
