package com.innowise.academy.authenticationservice.exception;

/**
 * Thrown when a registration uses a username that is already taken.
 */
public class UsernameAlreadyExistsException extends RuntimeException {

    /**
     * Creates the exception.
     *
     * @param username the username that is already taken
     */
    public UsernameAlreadyExistsException(String username) {
        super("Username already exists: " + username);
    }
}
