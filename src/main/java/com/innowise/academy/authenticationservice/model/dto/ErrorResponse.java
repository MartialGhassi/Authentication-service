package com.innowise.academy.authenticationservice.model.dto;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * Uniform error body returned by the API for every failed request.
 *
 * <p>It has the same shape as the User Service error body, so errors returned by the
 * User Service can be passed on to the client unchanged.
 *
 * @param timestamp   when the error occurred
 * @param status      the HTTP status code
 * @param error       the HTTP status reason phrase
 * @param message     a human-readable description of the problem
 * @param path        the request path that caused the error
 * @param fieldErrors the invalid fields and their messages, empty if not a validation error
 */
public record ErrorResponse(
        LocalDateTime timestamp,
        int status,
        String error,
        String message,
        String path,
        Map<String, String> fieldErrors
) {
}
