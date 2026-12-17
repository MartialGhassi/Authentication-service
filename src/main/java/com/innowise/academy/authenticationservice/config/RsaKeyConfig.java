package com.innowise.academy.authenticationservice.config;

import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Provides the RSA key pair used to sign JWTs with RS256, and its public part as a JWK.
 *
 * <p>The key pair is generated in memory at startup: the private key never leaves the
 * service, the public key is published through the JWKS endpoint.
 */
@Configuration
public class RsaKeyConfig {

    private static final String ALGORITHM = "RSA";
    private static final int KEY_SIZE = 2048;

    /**
     * Generates a new 2048-bit RSA key pair.
     *
     * @return the key pair used to sign and verify JWTs
     * @throws NoSuchAlgorithmException if the JVM does not support RSA
     */
    @Bean
    public KeyPair rsaKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
        generator.initialize(KEY_SIZE);
        return generator.generateKeyPair();
    }

    /**
     * Exposes the public key as a JSON Web Key; its id ({@code kid}) is the key's
     * thumbprint and is also written into the header of every issued JWT.
     *
     * @param rsaKeyPair the RSA key pair
     * @return the public key as a JWK, intended for signature verification with RS256
     */
    @Bean
    public RsaPublicJwk rsaPublicJwk(KeyPair rsaKeyPair) {
        return Jwks.builder()
                .key((RSAPublicKey) rsaKeyPair.getPublic())
                .algorithm("RS256")
                .publicKeyUse("sig")
                .idFromThumbprint()
                .build();
    }
}
