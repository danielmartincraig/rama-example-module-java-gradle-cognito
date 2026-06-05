package com.example.api.config;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import com.example.api.config.CognitoProperties;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;

/**
 * Unit tests for {@link CognitoProperties} validation and derived methods.
 * Validates: Requirements 5.1, 5.2, 5.3, 5.4
 */
class CognitoPropertiesValidationTest {

    private static Validator validator;

    @BeforeAll
    static void setUpValidator() {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            validator = factory.getValidator();
        }
    }

    private CognitoProperties validProperties() {
        return new CognitoProperties(
            "us-east-1",
            "us-east-1_ABC123",
            List.of("client1"),
            Map.of("admins", "ADMIN"),
            new CognitoProperties.JwksCache(60)
        );
    }

    @Nested
    @DisplayName("Required field validation")
    class RequiredFieldValidation {

        @Test
        @DisplayName("missing region causes validation failure")
        void missingRegionCausesValidationFailure() {
            var props = new CognitoProperties(
                null, "us-east-1_ABC123", List.of("client1"), null, null
            );
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations)
                .isNotEmpty()
                .anyMatch(v -> v.getPropertyPath().toString().equals("region"));
        }

        @Test
        @DisplayName("blank region causes validation failure")
        void blankRegionCausesValidationFailure() {
            var props = new CognitoProperties(
                "  ", "us-east-1_ABC123", List.of("client1"), null, null
            );
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations)
                .isNotEmpty()
                .anyMatch(v -> v.getPropertyPath().toString().equals("region"));
        }

        @Test
        @DisplayName("missing userPoolId causes validation failure")
        void missingUserPoolIdCausesValidationFailure() {
            var props = new CognitoProperties(
                "us-east-1", null, List.of("client1"), null, null
            );
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations)
                .isNotEmpty()
                .anyMatch(v -> v.getPropertyPath().toString().equals("userPoolId"));
        }

        @Test
        @DisplayName("blank userPoolId causes validation failure")
        void blankUserPoolIdCausesValidationFailure() {
            var props = new CognitoProperties(
                "us-east-1", "", List.of("client1"), null, null
            );
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations)
                .isNotEmpty()
                .anyMatch(v -> v.getPropertyPath().toString().equals("userPoolId"));
        }

        @Test
        @DisplayName("null allowedClientIds causes validation failure")
        void nullAllowedClientIdsCausesValidationFailure() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", null, null, null
            );
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations)
                .isNotEmpty()
                .anyMatch(v -> v.getPropertyPath().toString().equals("allowedClientIds"));
        }

        @Test
        @DisplayName("empty allowedClientIds causes validation failure")
        void emptyAllowedClientIdsCausesValidationFailure() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of(), null, null
            );
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations)
                .isNotEmpty()
                .anyMatch(v -> v.getPropertyPath().toString().equals("allowedClientIds"));
        }

        @Test
        @DisplayName("valid properties produce no violations")
        void validPropertiesProduceNoViolations() {
            var props = validProperties();
            Set<ConstraintViolation<CognitoProperties>> violations = validator.validate(props);
            assertThat(violations).isEmpty();
        }
    }

    @Nested
    @DisplayName("Default values")
    class DefaultValues {

        @Test
        @DisplayName("groupRoleMappings defaults to empty map when null")
        void groupRoleMappingsDefaultsToEmptyMap() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of("client1"), null, null
            );
            assertThat(props.groupRoleMappings()).isNotNull().isEmpty();
        }

        @Test
        @DisplayName("jwksCache defaults to 60 minutes when null")
        void jwksCacheDefaultsTo60Minutes() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of("client1"), null, null
            );
            assertThat(props.jwksCache()).isNotNull();
            assertThat(props.jwksCache().ttlMinutes()).isEqualTo(60);
        }

        @Test
        @DisplayName("explicit groupRoleMappings is preserved")
        void explicitGroupRoleMappingsIsPreserved() {
            var mappings = Map.of("admins", "ADMIN", "users", "USER");
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of("client1"), mappings, null
            );
            assertThat(props.groupRoleMappings()).isEqualTo(mappings);
        }

        @Test
        @DisplayName("explicit jwksCache is preserved")
        void explicitJwksCacheIsPreserved() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of("client1"), null,
                new CognitoProperties.JwksCache(120)
            );
            assertThat(props.jwksCache().ttlMinutes()).isEqualTo(120);
        }
    }

    @Nested
    @DisplayName("Derived URIs")
    class DerivedUris {

        @Test
        @DisplayName("issuerUri returns correctly formatted URL")
        void issuerUriReturnsCorrectlyFormattedUrl() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of("client1"), null, null
            );
            assertThat(props.issuerUri())
                .isEqualTo("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_ABC123");
        }

        @Test
        @DisplayName("jwksUri returns correctly formatted URL")
        void jwksUriReturnsCorrectlyFormattedUrl() {
            var props = new CognitoProperties(
                "us-east-1", "us-east-1_ABC123", List.of("client1"), null, null
            );
            assertThat(props.jwksUri())
                .isEqualTo("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_ABC123/.well-known/jwks.json");
        }

        @Test
        @DisplayName("issuerUri with different region and pool id")
        void issuerUriWithDifferentRegionAndPoolId() {
            var props = new CognitoProperties(
                "eu-west-2", "eu-west-2_XYZ789", List.of("client1"), null, null
            );
            assertThat(props.issuerUri())
                .isEqualTo("https://cognito-idp.eu-west-2.amazonaws.com/eu-west-2_XYZ789");
        }

        @Test
        @DisplayName("jwksUri is derived from issuerUri")
        void jwksUriIsDerivedFromIssuerUri() {
            var props = new CognitoProperties(
                "ap-southeast-1", "ap-southeast-1_TEST", List.of("client1"), null, null
            );
            assertThat(props.jwksUri())
                .isEqualTo(props.issuerUri() + "/.well-known/jwks.json");
        }
    }
}
