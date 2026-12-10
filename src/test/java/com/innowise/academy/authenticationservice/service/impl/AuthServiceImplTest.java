package com.innowise.academy.authenticationservice.service.impl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.innowise.academy.authenticationservice.client.UserServiceClient;
import com.innowise.academy.authenticationservice.exception.InvalidTokenException;
import com.innowise.academy.authenticationservice.exception.UserServiceException;
import com.innowise.academy.authenticationservice.exception.UsernameAlreadyExistsException;
import com.innowise.academy.authenticationservice.model.dto.LoginRequest;
import com.innowise.academy.authenticationservice.model.dto.RefreshRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterRequest;
import com.innowise.academy.authenticationservice.model.dto.RegisterResponse;
import com.innowise.academy.authenticationservice.model.dto.TokenResponse;
import com.innowise.academy.authenticationservice.model.dto.UserProfileRequest;
import com.innowise.academy.authenticationservice.model.entity.CredentialEntity;
import com.innowise.academy.authenticationservice.model.entity.Role;
import com.innowise.academy.authenticationservice.model.mapper.CredentialMapper;
import com.innowise.academy.authenticationservice.repository.CredentialRepository;
import com.innowise.academy.authenticationservice.service.JwtService;
import io.jsonwebtoken.Claims;
import java.time.LocalDate;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Unit tests for {@link AuthServiceImpl}, with all its collaborators mocked.
 */
@ExtendWith(MockitoExtension.class)
class AuthServiceImplTest {

    private static final Long USER_ID = 1L;
    private static final String USERNAME = "anna";
    private static final String PASSWORD = "password123";
    private static final String PASSWORD_HASH = "$2a$10$hash";
    private static final String ACCESS_TOKEN = "access-token";
    private static final String REFRESH_TOKEN = "refresh-token";

    @Mock
    private CredentialRepository credentialRepository;

    @Mock
    private CredentialMapper credentialMapper;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @Mock
    private UserServiceClient userServiceClient;

    @Mock
    private Claims claims;

    @InjectMocks
    private AuthServiceImpl authService;

    private RegisterRequest registerRequest;
    private UserProfileRequest profileRequest;
    private CredentialEntity credential;

    @BeforeEach
    void setUp() {
        registerRequest = new RegisterRequest(USERNAME, PASSWORD, "Anna", "Smith",
                LocalDate.of(1995, 5, 10), "anna.smith@example.com");
        profileRequest = new UserProfileRequest("Anna", "Smith",
                LocalDate.of(1995, 5, 10), "anna.smith@example.com");
        credential = new CredentialEntity();
        credential.setUserId(USER_ID);
        credential.setUsername(USERNAME);
        credential.setPasswordHash(PASSWORD_HASH);
        credential.setRole(Role.USER);
    }

    @Test
    void registerCreatesUserProfileAndSavesCredentials() {
        RegisterResponse response = new RegisterResponse(USER_ID, USERNAME, Role.USER);
        when(credentialRepository.existsByUsername(USERNAME)).thenReturn(false);
        when(passwordEncoder.encode(PASSWORD)).thenReturn(PASSWORD_HASH);
        when(credentialMapper.toUserProfileRequest(registerRequest)).thenReturn(profileRequest);
        when(userServiceClient.createUser(profileRequest)).thenReturn(USER_ID);
        when(credentialMapper.toEntity(registerRequest, USER_ID, PASSWORD_HASH))
                .thenReturn(credential);
        when(credentialRepository.saveAndFlush(credential)).thenReturn(credential);
        when(credentialMapper.toRegisterResponse(credential)).thenReturn(response);

        RegisterResponse result = authService.register(registerRequest);

        assertThat(result).isEqualTo(response);
        verify(credentialRepository).saveAndFlush(credential);
    }

    @Test
    void registerThrowsWhenUsernameAlreadyExists() {
        when(credentialRepository.existsByUsername(USERNAME)).thenReturn(true);

        assertThatThrownBy(() -> authService.register(registerRequest))
                .isInstanceOf(UsernameAlreadyExistsException.class);
        verifyNoInteractions(userServiceClient);
        verify(credentialRepository, never()).saveAndFlush(any());
    }

    @Test
    void registerDoesNotSaveCredentialsWhenUserServiceFails() {
        UserServiceException failure = new UserServiceException("User Service down", null);
        when(credentialRepository.existsByUsername(USERNAME)).thenReturn(false);
        when(passwordEncoder.encode(PASSWORD)).thenReturn(PASSWORD_HASH);
        when(credentialMapper.toUserProfileRequest(registerRequest)).thenReturn(profileRequest);
        when(userServiceClient.createUser(profileRequest)).thenThrow(failure);

        assertThatThrownBy(() -> authService.register(registerRequest)).isSameAs(failure);
        verify(credentialRepository, never()).saveAndFlush(any());
    }

    @Test
    void registerDeletesUserProfileWhenSavingCredentialsFails() {
        DataIntegrityViolationException failure =
                new DataIntegrityViolationException("duplicate user_id");
        stubRegisterUntilSave();
        when(credentialRepository.saveAndFlush(credential)).thenThrow(failure);

        assertThatThrownBy(() -> authService.register(registerRequest)).isSameAs(failure);
        verify(userServiceClient).deleteUser(USER_ID);
    }

    @Test
    void registerKeepsOriginalErrorWhenCompensationFails() {
        DataIntegrityViolationException failure =
                new DataIntegrityViolationException("duplicate user_id");
        UserServiceException deleteFailure = new UserServiceException("delete failed", null);
        stubRegisterUntilSave();
        when(credentialRepository.saveAndFlush(credential)).thenThrow(failure);
        doThrow(deleteFailure).when(userServiceClient).deleteUser(USER_ID);

        assertThatThrownBy(() -> authService.register(registerRequest))
                .isSameAs(failure)
                .satisfies(thrown -> assertThat(thrown.getSuppressed())
                        .containsExactly(deleteFailure));
    }

    @Test
    void loginReturnsTokensWhenCredentialsAreValid() {
        when(credentialRepository.findByUsername(USERNAME)).thenReturn(Optional.of(credential));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);
        when(jwtService.generateAccessToken(USER_ID, Role.USER)).thenReturn(ACCESS_TOKEN);
        when(jwtService.generateRefreshToken(USER_ID, Role.USER)).thenReturn(REFRESH_TOKEN);

        TokenResponse result = authService.login(new LoginRequest(USERNAME, PASSWORD));

        assertThat(result).isEqualTo(new TokenResponse(ACCESS_TOKEN, REFRESH_TOKEN));
    }

    @Test
    void loginThrowsWhenUsernameIsUnknown() {
        when(credentialRepository.findByUsername(USERNAME)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login(new LoginRequest(USERNAME, PASSWORD)))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Invalid username or password");
        verifyNoInteractions(jwtService);
    }

    @Test
    void loginThrowsWhenPasswordIsWrong() {
        when(credentialRepository.findByUsername(USERNAME)).thenReturn(Optional.of(credential));
        when(passwordEncoder.matches("wrong-password", PASSWORD_HASH)).thenReturn(false);

        assertThatThrownBy(() -> authService.login(new LoginRequest(USERNAME, "wrong-password")))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Invalid username or password");
        verifyNoInteractions(jwtService);
    }

    @Test
    void refreshReturnsNewAccessTokenWhenRefreshTokenIsValid() {
        when(jwtService.parseToken(REFRESH_TOKEN)).thenReturn(claims);
        when(claims.get(JwtServiceImpl.TYPE_CLAIM, String.class))
                .thenReturn(JwtServiceImpl.REFRESH_TYPE);
        when(claims.get(JwtServiceImpl.USER_ID_CLAIM, Long.class)).thenReturn(USER_ID);
        when(claims.get(JwtServiceImpl.ROLE_CLAIM, String.class)).thenReturn("USER");
        when(jwtService.generateAccessToken(USER_ID, Role.USER)).thenReturn(ACCESS_TOKEN);

        TokenResponse result = authService.refresh(new RefreshRequest(REFRESH_TOKEN));

        assertThat(result).isEqualTo(new TokenResponse(ACCESS_TOKEN, REFRESH_TOKEN));
    }

    @Test
    void refreshThrowsWhenTokenIsNotARefreshToken() {
        when(jwtService.parseToken(ACCESS_TOKEN)).thenReturn(claims);
        when(claims.get(JwtServiceImpl.TYPE_CLAIM, String.class))
                .thenReturn(JwtServiceImpl.ACCESS_TYPE);

        assertThatThrownBy(() -> authService.refresh(new RefreshRequest(ACCESS_TOKEN)))
                .isInstanceOf(InvalidTokenException.class);
        verify(jwtService, never()).generateAccessToken(any(), any());
    }

    private void stubRegisterUntilSave() {
        when(credentialRepository.existsByUsername(USERNAME)).thenReturn(false);
        when(passwordEncoder.encode(PASSWORD)).thenReturn(PASSWORD_HASH);
        when(credentialMapper.toUserProfileRequest(registerRequest)).thenReturn(profileRequest);
        when(userServiceClient.createUser(profileRequest)).thenReturn(USER_ID);
        when(credentialMapper.toEntity(registerRequest, USER_ID, PASSWORD_HASH))
                .thenReturn(credential);
    }
}
