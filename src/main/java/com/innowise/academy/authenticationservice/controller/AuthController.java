package com.innowise.academy.authenticationservice.controller;

import com.innowise.academy.authenticationservice.model.dto.LoginRequest;
import com.innowise.academy.authenticationservice.model.dto.RefreshRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterResponse;
import com.innowise.academy.authenticationservice.model.dto.TokenResponse;
import com.innowise.academy.authenticationservice.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST endpoints for registration, login and token refresh.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    /**
     * Creates the controller.
     *
     * @param authService the authentication logic
     */
    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    /**
     * Registers a new account with the {@code USER} role.
     *
     * @param request the registration data
     * @return {@code 201 Created} with the created account
     */
    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    /**
     * Authenticates a user.
     *
     * @param request the login data
     * @return {@code 200 OK} with an access and a refresh token
     */
    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.login(request));
    }

    /**
     * Issues a new access token.
     *
     * @param request the refresh token
     * @return {@code 200 OK} with a new access token and the same refresh token
     */
    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@Valid @RequestBody RefreshRequest request) {
        return ResponseEntity.ok(authService.refresh(request));
    }
}
