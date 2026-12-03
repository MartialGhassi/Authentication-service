package com.innowise.academy.authenticationservice.service.impl;

import com.innowise.academy.authenticationservice.client.UserServiceClient;
import com.innowise.academy.authenticationservice.exception.InvalidTokenException;
import com.innowise.academy.authenticationservice.exception.UserServiceException;
import com.innowise.academy.authenticationservice.exception.UsernameAlreadyExistsException;
import com.innowise.academy.authenticationservice.model.dto.LoginRequest;
import com.innowise.academy.authenticationservice.model.dto.RefreshRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterResponse;
import com.innowise.academy.authenticationservice.model.dto.TokenResponse;
import com.innowise.academy.authenticationservice.model.entity.CredentialEntity;
import com.innowise.academy.authenticationservice.model.entity.Role;
import com.innowise.academy.authenticationservice.model.mapper.CredentialMapper;
import com.innowise.academy.authenticationservice.repository.CredentialRepository;
import com.innowise.academy.authenticationservice.service.AuthService;
import com.innowise.academy.authenticationservice.service.JwtService;
import io.jsonwebtoken.Claims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link AuthService} implementation.
 */
@Service
public class AuthServiceImpl implements AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthServiceImpl.class);
    private static final String INVALID_CREDENTIALS = "Invalid username or password";

    private final CredentialRepository credentialRepository;
    private final CredentialMapper credentialMapper;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final UserServiceClient userServiceClient;

    /**
     * Creates the service.
     *
     * @param credentialRepository access to stored credentials
     * @param credentialMapper     DTO / entity conversions
     * @param passwordEncoder      BCrypt password hashing
     * @param jwtService           token creation and validation
     * @param userServiceClient    client of the User Service
     */
    public AuthServiceImpl(
            CredentialRepository credentialRepository,
            CredentialMapper credentialMapper,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            UserServiceClient userServiceClient) {
        this.credentialRepository = credentialRepository;
        this.credentialMapper = credentialMapper;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.userServiceClient = userServiceClient;
    }

    /**
     * {@inheritDoc}
     *
     * <p>Deliberately not {@code @Transactional}: the credentials are written with
     * {@code saveAndFlush}, which runs in its own transaction and commits before
     * returning. A database error is therefore raised inside the {@code try} block and
     * triggers the compensation. With a surrounding transaction the error could only
     * appear at commit time, after this method has returned, and the remote HTTP call
     * would hold a database connection open.
     */
    @Override
    public RegisterResponse register(RegisterRequest request) {
        if (credentialRepository.existsByUsername(request.username())) {
            throw new UsernameAlreadyExistsException(request.username());
        }
        String passwordHash = passwordEncoder.encode(request.password());
        Long userId = userServiceClient.createUser(credentialMapper.toUserProfileRequest(request));
        CredentialEntity credential = credentialMapper.toEntity(request, userId, passwordHash);
        CredentialEntity saved;
        try {
            saved = credentialRepository.saveAndFlush(credential);
        } catch (RuntimeException e) {
            compensateUserCreation(userId, e);
            throw e;
        }
        return credentialMapper.toRegisterResponse(saved);
    }

    @Override
    @Transactional(readOnly = true)
    public TokenResponse login(LoginRequest request) {
        CredentialEntity credential = credentialRepository.findByUsername(request.username())
                .filter(found -> passwordEncoder.matches(request.password(),
                        found.getPasswordHash()))
                .orElseThrow(() -> new BadCredentialsException(INVALID_CREDENTIALS));
        return new TokenResponse(
                jwtService.generateAccessToken(credential.getUserId(), credential.getRole()),
                jwtService.generateRefreshToken(credential.getUserId(), credential.getRole()));
    }

    @Override
    public TokenResponse refresh(RefreshRequest request) {
        Claims claims = jwtService.parseToken(request.refreshToken());
        String type = claims.get(JwtServiceImpl.TYPE_CLAIM, String.class);
        if (!JwtServiceImpl.REFRESH_TYPE.equals(type)) {
            throw new InvalidTokenException("A refresh token is required");
        }
        Long userId = claims.get(JwtServiceImpl.USER_ID_CLAIM, Long.class);
        Role role = Role.valueOf(claims.get(JwtServiceImpl.ROLE_CLAIM, String.class));
        return new TokenResponse(
                jwtService.generateAccessToken(userId, role),
                request.refreshToken());
    }

    private void compensateUserCreation(Long userId, RuntimeException cause) {
        log.warn("Saving credentials failed, deleting user {} in the User Service", userId);
        try {
            userServiceClient.deleteUser(userId);
        } catch (UserServiceException deleteError) {
            log.error("Compensation failed: user {} has no credentials", userId, deleteError);
            cause.addSuppressed(deleteError);
        }
    }
}
