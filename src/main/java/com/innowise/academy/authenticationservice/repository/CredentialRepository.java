package com.innowise.academy.authenticationservice.repository;

import com.innowise.academy.authenticationservice.model.entity.CredentialEntity;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Data access for {@link CredentialEntity} entities.
 */
public interface CredentialRepository extends JpaRepository<CredentialEntity, Long> {

    /**
     * Finds the credentials of an account by its login name.
     *
     * @param username the login name
     * @return the credentials, empty if no account uses this username
     */
    Optional<CredentialEntity> findByUsername(String username);

    /**
     * Checks whether a login name is already taken.
     *
     * @param username the login name
     * @return {@code true} if an account with this username exists
     */
    boolean existsByUsername(String username);
}
