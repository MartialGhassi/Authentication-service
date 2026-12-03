package com.innowise.academy.authenticationservice.model.dto;

/**
 * Part of the User Service response to {@code POST /api/users} that the Auth Service
 * needs; the other fields of the response are ignored.
 *
 * @param id the id generated for the new user
 */
public record UserProfileResponse(
        Long id
) {
}
