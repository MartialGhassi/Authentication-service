package com.innowise.academy.authenticationservice.exception;

/**
 * Thrown when a call to the User Service fails.
 */
public class UserServiceException extends RuntimeException {

    /**
     * Creates the exception.
     *
     * @param message what went wrong
     * @param cause   the original exception, may be {@code null}
     */
    public UserServiceException(String message, Throwable cause) {
        super(message, cause);
    }
}
