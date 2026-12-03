package com.innowise.academy.authenticationservice.model.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Past;
import jakarta.validation.constraints.Size;
import java.time.LocalDate;

/**
 * Registration data: login credentials plus the profile created in the User Service.
 *
 * <p>The password is limited to 72 characters because BCrypt ignores everything
 * beyond 72 bytes.
 *
 * @param username  the login name, unique across accounts
 * @param password  the raw password, only kept long enough to be hashed
 * @param name      the first name of the user
 * @param surname   the last name of the user
 * @param birthDate the birth date of the user, in the past
 * @param email     the email address of the user
 */
public record RegisterRequest(
        @NotBlank @Size(min = 3, max = 50) String username,
        @NotBlank @Size(min = 8, max = 72) String password,
        @NotBlank @Size(max = 100) String name,
        @NotBlank @Size(max = 100) String surname,
        @Past LocalDate birthDate,
        @NotBlank @Email @Size(max = 255) String email
) {
}
