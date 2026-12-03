package com.innowise.academy.authenticationservice.model.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Login credentials of an account, mapped to the {@code credentials} table.
 *
 * <p>{@code userId} references the user in the User Service; it is not a foreign key
 * because each service owns its own database. {@code passwordHash} always holds a BCrypt
 * hash, never the raw password.
 */
@Entity
@Table(name = "credentials")
@Getter
@Setter
@NoArgsConstructor
public class CredentialEntity extends BaseEntity {

    @Column(name = "user_id", nullable = false, unique = true)
    private Long userId;

    @Column(nullable = false, unique = true)
    private String username;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Role role;
}
