package com.innowise.academy.authenticationservice.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * The annotated string must not be longer than {@link #value()} bytes once encoded in
 * UTF-8. {@code null} is considered valid.
 *
 * <p>Unlike {@code @Size}, which counts characters, this counts bytes: needed for
 * passwords hashed with BCrypt, which rejects inputs longer than 72 bytes.
 */
@Documented
@Constraint(validatedBy = MaxBytesValidator.class)
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface MaxBytes {

    /**
     * The maximum number of UTF-8 bytes.
     *
     * @return the byte limit
     */
    int value();

    /**
     * The error message.
     *
     * @return the message template
     */
    String message() default "must not exceed {value} bytes";

    /**
     * The validation groups.
     *
     * @return the groups
     */
    Class<?>[] groups() default {};

    /**
     * The payload attached to the constraint.
     *
     * @return the payload
     */
    Class<? extends Payload>[] payload() default {};
}
