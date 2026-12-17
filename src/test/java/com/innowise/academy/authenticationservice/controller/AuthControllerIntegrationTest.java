package com.innowise.academy.authenticationservice.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.innowise.academy.authenticationservice.TestcontainersConfiguration;
import com.innowise.academy.authenticationservice.client.UserServiceClient;
import com.innowise.academy.authenticationservice.exception.UserServiceException;
import com.innowise.academy.authenticationservice.model.entity.CredentialEntity;
import com.innowise.academy.authenticationservice.model.entity.Role;
import com.innowise.academy.authenticationservice.repository.CredentialRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Integration tests for {@link AuthController}: real security, validation, BCrypt, JWT
 * and database (Testcontainers), with only the User Service client mocked.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class AuthControllerIntegrationTest {

    private static final Long USER_ID = 1L;
    private static final String USERNAME = "anna";
    private static final String PASSWORD = "password123";

    private static final String REGISTER_JSON_TEMPLATE = """
            {
              "username": "%s",
              "password": "%s",
              "name": "Anna",
              "surname": "Smith",
              "birthDate": "1995-05-10",
              "email": "anna.smith@example.com"
            }
            """;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CredentialRepository credentialRepository;

    @MockitoBean
    private UserServiceClient userServiceClient;

    @BeforeEach
    void cleanUp() {
        credentialRepository.deleteAll();
    }

    @Test
    void registerReturns201AndStoresHashedPassword() throws Exception {
        when(userServiceClient.createUser(any())).thenReturn(USER_ID);

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(USERNAME, PASSWORD)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.userId").value(USER_ID))
                .andExpect(jsonPath("$.username").value(USERNAME))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist());

        CredentialEntity saved = credentialRepository.findByUsername(USERNAME).orElseThrow();
        assertThat(saved.getPasswordHash()).isNotEqualTo(PASSWORD).startsWith("$2a$");
        assertThat(saved.getRole()).isEqualTo(Role.USER);
    }

    @Test
    void registerWithTakenUsernameReturns409() throws Exception {
        registerUser();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(USERNAME, PASSWORD)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("Username already exists: " + USERNAME));
    }

    @Test
    void registerWithInvalidBodyReturns400WithFieldErrors() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson("ab", "short")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.username").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());

        verify(userServiceClient, never()).createUser(any());
    }

    @Test
    void registerWithPasswordLongerThan72BytesReturns400() throws Exception {
        String multibytePassword = "é".repeat(40);

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(USERNAME, multibytePassword)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.password").exists());

        verify(userServiceClient, never()).createUser(any());
    }

    @Test
    void registerWhenUserServiceIsDownReturns503() throws Exception {
        when(userServiceClient.createUser(any()))
                .thenThrow(new UserServiceException("connection refused", null));

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(USERNAME, PASSWORD)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value("User Service is unavailable"));

        assertThat(credentialRepository.existsByUsername(USERNAME)).isFalse();
    }

    @Test
    void loginWithValidCredentialsReturnsTokens() throws Exception {
        registerUser();

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(USERNAME, PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
    }

    @Test
    void loginWithWrongPasswordReturns401() throws Exception {
        registerUser();

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(USERNAME, "wrong-password")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid username or password"));
    }

    @Test
    void loginWithUnknownUsernameReturns401() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson("nobody", PASSWORD)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid username or password"));
    }

    @Test
    void refreshWithRefreshTokenReturnsNewAccessToken() throws Exception {
        registerUser();
        String refreshToken = loginAndRead("$.refreshToken");

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshJson(refreshToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").value(refreshToken));
    }

    @Test
    void refreshWithAccessTokenReturns401() throws Exception {
        registerUser();
        String accessToken = loginAndRead("$.accessToken");

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshJson(accessToken)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid token"));
    }

    @Test
    void refreshWithMalformedTokenReturns401() throws Exception {
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshJson("not-a-jwt")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid token"));
    }

    private void registerUser() throws Exception {
        when(userServiceClient.createUser(any())).thenReturn(USER_ID);
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(USERNAME, PASSWORD)))
                .andExpect(status().isCreated());
    }

    private String loginAndRead(String jsonPath) throws Exception {
        String body = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(USERNAME, PASSWORD)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        return JsonPath.read(body, jsonPath);
    }

    private static String registerJson(String username, String password) {
        return REGISTER_JSON_TEMPLATE.formatted(username, password);
    }

    private static String loginJson(String username, String password) {
        return """
                {"username": "%s", "password": "%s"}
                """.formatted(username, password);
    }

    private static String refreshJson(String refreshToken) {
        return """
                {"refreshToken": "%s"}
                """.formatted(refreshToken);
    }
}
