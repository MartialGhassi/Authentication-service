package com.innowise.academy.authenticationservice.model.entity;

/**
 * Authorization role of an account, stored as text in {@code credentials.role}
 * and put into the {@code role} claim of the issued JWTs.
 */
public enum Role {
    ADMIN,
    USER
}
