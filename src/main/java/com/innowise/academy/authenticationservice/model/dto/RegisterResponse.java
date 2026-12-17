package com.innowise.academy.authenticationservice.model.dto;

import com.innowise.academy.authenticationservice.model.entity.Role;

/**
 * Account created by the registration endpoint.
 *
 * @param userId   the id of the user in the User Service
 * @param username the login name
 * @param role     the role of the account
 */
public record RegisterResponse(
        Long userId,
        String username,
        Role role
) {
}
