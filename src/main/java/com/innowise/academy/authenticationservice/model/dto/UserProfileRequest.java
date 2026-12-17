package com.innowise.academy.authenticationservice.model.dto;

import java.time.LocalDate;

/**
 * Body of {@code POST /api/users} sent to the User Service.
 *
 * @param name      the first name of the user
 * @param surname   the last name of the user
 * @param birthDate the birth date of the user
 * @param email     the email address of the user
 */
public record UserProfileRequest(
        String name,
        String surname,
        LocalDate birthDate,
        String email
) {
}
