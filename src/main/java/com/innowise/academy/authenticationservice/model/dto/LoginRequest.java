package com.innowise.academy.authenticationservice.model.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Login data.
 *
 * @param username the login name
 * @param password the raw password
 */
public record LoginRequest(
        @NotBlank String username,
        @NotBlank String password
) {
}
