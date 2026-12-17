package com.innowise.academy.authenticationservice.service;

import com.innowise.academy.authenticationservice.model.dto.LoginRequest;
import com.innowise.academy.authenticationservice.model.dto.RefreshRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterResponse;
import com.innowise.academy.authenticationservice.model.dto.TokenResponse;

/**
 * Registration, login and token refresh.
 */
public interface AuthService {

    /**
     * Creates the user profile in the User Service, then stores the credentials locally.
     *
     * <p>If the local save fails, the profile is deleted again (compensating transaction)
     * so that no profile is left without credentials.
     *
     * @param request the registration data
     * @return the created account
     * @throws com.innowise.academy.authenticationservice.exception.UsernameAlreadyExistsException
     *         if the username is already taken
     * @throws com.innowise.academy.authenticationservice.exception.UserServiceException
     *         if the User Service call fails
     */
    RegisterResponse register(RegisterRequest request);

    /**
     * Checks the username and password and issues an access and a refresh token.
     *
     * @param request the login data
     * @return the issued tokens
     * @throws org.springframework.security.authentication.BadCredentialsException
     *         if the username is unknown or the password is wrong
     */
    TokenResponse login(LoginRequest request);

    /**
     * Issues a new access token from a valid refresh token.
     *
     * @param request the refresh token
     * @return a new access token and the same refresh token
     * @throws io.jsonwebtoken.ExpiredJwtException if the refresh token has expired
     * @throws io.jsonwebtoken.JwtException        if the refresh token is invalid
     * @throws com.innowise.academy.authenticationservice.exception.InvalidTokenException
     *         if the token is not a refresh token
     */
    TokenResponse refresh(RefreshRequest request);
}
