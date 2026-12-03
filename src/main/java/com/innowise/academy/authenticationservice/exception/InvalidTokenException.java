package com.innowise.academy.authenticationservice.exception;

/**
 * Thrown when a token is valid but cannot be used for the requested operation,
 * e.g. an access token sent to the refresh endpoint.
 */
public class InvalidTokenException extends RuntimeException {

    /**
     * Creates the exception.
     *
     * @param message why the token is rejected
     */
    public InvalidTokenException(String message) {
        super(message);
    }
}
