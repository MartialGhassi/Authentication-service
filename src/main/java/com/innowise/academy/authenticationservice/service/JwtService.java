package com.innowise.academy.authenticationservice.service;

import com.innowise.academy.authenticationservice.model.entity.Role;
import io.jsonwebtoken.Claims;

/**
 * Issues and validates JWTs signed with RS256.
 *
 * <p>Every token carries the {@code user_id} and {@code role} claims, plus a
 * {@code type} claim telling an access token from a refresh token.
 */
public interface JwtService {

    /**
     * Creates a short-lived access token, sent by clients with every request.
     *
     * @param userId the id of the user in the User Service
     * @param role   the role of the user
     * @return the signed access token
     */
    String generateAccessToken(Long userId, Role role);

    /**
     * Creates a long-lived refresh token, only used to obtain a new access token.
     *
     * @param userId the id of the user in the User Service
     * @param role   the role of the user
     * @return the signed refresh token
     */
    String generateRefreshToken(Long userId, Role role);

    /**
     * Verifies the signature and expiration of a token and returns its claims.
     *
     * @param token the compact JWT
     * @return the claims of the token
     * @throws io.jsonwebtoken.ExpiredJwtException if the token has expired
     * @throws io.jsonwebtoken.JwtException        if the token is malformed or its
     *                                             signature is invalid
     */
    Claims parseToken(String token);
}
