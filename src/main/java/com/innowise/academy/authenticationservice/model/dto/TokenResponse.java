package com.innowise.academy.authenticationservice.model.dto;

/**
 * Pair of JWTs returned by the login and refresh endpoints.
 *
 * @param accessToken  the short-lived token to send with every request
 * @param refreshToken the long-lived token used to obtain a new access token
 */
public record TokenResponse(
        String accessToken,
        String refreshToken
) {
}
