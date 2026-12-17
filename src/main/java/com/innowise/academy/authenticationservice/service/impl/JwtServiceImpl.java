package com.innowise.academy.authenticationservice.service.impl;

import com.innowise.academy.authenticationservice.model.entity.Role;
import com.innowise.academy.authenticationservice.service.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.RsaPublicJwk;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * {@link JwtService} implementation based on jjwt, signing with the RSA private key
 * (RS256) and verifying with the matching public key.
 */
@Service
public class JwtServiceImpl implements JwtService {

    static final String USER_ID_CLAIM = "user_id";
    static final String ROLE_CLAIM = "role";
    static final String TYPE_CLAIM = "type";
    static final String ACCESS_TYPE = "access";
    static final String REFRESH_TYPE = "refresh";

    private final KeyPair rsaKeyPair;
    private final String keyId;
    private final Duration accessTokenExpiration;
    private final Duration refreshTokenExpiration;

    /**
     * Creates the service.
     *
     * @param rsaKeyPair             the RSA key pair used to sign and verify tokens
     * @param rsaPublicJwk           the public key as a JWK, whose id goes into the
     *                               token header ({@code kid})
     * @param accessTokenExpiration  lifetime of access tokens
     * @param refreshTokenExpiration lifetime of refresh tokens
     */
    public JwtServiceImpl(
            KeyPair rsaKeyPair,
            RsaPublicJwk rsaPublicJwk,
            @Value("${jwt.access-token-expiration}") Duration accessTokenExpiration,
            @Value("${jwt.refresh-token-expiration}") Duration refreshTokenExpiration) {
        this.rsaKeyPair = rsaKeyPair;
        this.keyId = rsaPublicJwk.getId();
        this.accessTokenExpiration = accessTokenExpiration;
        this.refreshTokenExpiration = refreshTokenExpiration;
    }

    @Override
    public String generateAccessToken(Long userId, Role role) {
        return generateToken(userId, role, ACCESS_TYPE, accessTokenExpiration);
    }

    @Override
    public String generateRefreshToken(Long userId, Role role) {
        return generateToken(userId, role, REFRESH_TYPE, refreshTokenExpiration);
    }

    @Override
    public Claims parseToken(String token) {
        return Jwts.parser()
                .verifyWith(rsaKeyPair.getPublic())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private String generateToken(Long userId, Role role, String type, Duration expiration) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header()
                .keyId(keyId)
                .and()
                .claim(USER_ID_CLAIM, userId)
                .claim(ROLE_CLAIM, role.name())
                .claim(TYPE_CLAIM, type)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(expiration)))
                .signWith(rsaKeyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }
}
