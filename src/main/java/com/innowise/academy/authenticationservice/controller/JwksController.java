package com.innowise.academy.authenticationservice.controller;

import io.jsonwebtoken.security.RsaPublicJwk;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Publishes the public signing key as a JSON Web Key Set, so that other services can
 * verify the JWTs issued by this service locally.
 */
@RestController
public class JwksController {

    private final RsaPublicJwk rsaPublicJwk;

    /**
     * Creates the controller.
     *
     * @param rsaPublicJwk the public key to publish
     */
    public JwksController(RsaPublicJwk rsaPublicJwk) {
        this.rsaPublicJwk = rsaPublicJwk;
    }

    /**
     * Returns the key set containing the RS256 public key.
     *
     * @return {@code 200 OK} with {@code {"keys": [ ... ]}}
     */
    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> getJwks() {
        return ResponseEntity.ok(Map.of("keys", List.of(rsaPublicJwk)));
    }
}
