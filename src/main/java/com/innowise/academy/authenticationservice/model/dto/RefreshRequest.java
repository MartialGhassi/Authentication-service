package com.innowise.academy.authenticationservice.model.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request for a new access token.
 *
 * @param refreshToken a refresh token previously returned by the login endpoint
 */
public record RefreshRequest(
        @NotBlank String refreshToken
) {
}
