package com.innowise.academy.authenticationservice.service.impl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.innowise.academy.authenticationservice.config.RsaKeyConfig;
import com.innowise.academy.authenticationservice.model.entity.Role;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.RsaPublicJwk;
import io.jsonwebtoken.security.SignatureException;
import java.security.KeyPair;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link JwtServiceImpl}, using a real RSA key pair generated in memory.
 */
class JwtServiceImplTest {

    private static final Long USER_ID = 42L;
    private static final Duration ACCESS_EXPIRATION = Duration.ofMinutes(15);
    private static final Duration REFRESH_EXPIRATION = Duration.ofDays(7);

    private final RsaKeyConfig rsaKeyConfig = new RsaKeyConfig();

    private KeyPair keyPair;
    private RsaPublicJwk publicJwk;
    private JwtServiceImpl jwtService;

    @BeforeEach
    void setUp() throws Exception {
        keyPair = rsaKeyConfig.rsaKeyPair();
        publicJwk = rsaKeyConfig.rsaPublicJwk(keyPair);
        jwtService = new JwtServiceImpl(keyPair, publicJwk, ACCESS_EXPIRATION, REFRESH_EXPIRATION);
    }

    @Test
    void generateAccessTokenContainsUserIdRoleAndAccessType() {
        String token = jwtService.generateAccessToken(USER_ID, Role.USER);

        Claims claims = jwtService.parseToken(token);

        assertThat(claims.get(JwtServiceImpl.USER_ID_CLAIM, Long.class)).isEqualTo(USER_ID);
        assertThat(claims.get(JwtServiceImpl.ROLE_CLAIM, String.class)).isEqualTo("USER");
        assertThat(claims.get(JwtServiceImpl.TYPE_CLAIM, String.class))
                .isEqualTo(JwtServiceImpl.ACCESS_TYPE);
        assertThat(lifetimeOf(claims)).isEqualTo(ACCESS_EXPIRATION);
    }

    @Test
    void generateRefreshTokenContainsRefreshTypeAndLongerLifetime() {
        String token = jwtService.generateRefreshToken(USER_ID, Role.ADMIN);

        Claims claims = jwtService.parseToken(token);

        assertThat(claims.get(JwtServiceImpl.ROLE_CLAIM, String.class)).isEqualTo("ADMIN");
        assertThat(claims.get(JwtServiceImpl.TYPE_CLAIM, String.class))
                .isEqualTo(JwtServiceImpl.REFRESH_TYPE);
        assertThat(lifetimeOf(claims)).isEqualTo(REFRESH_EXPIRATION);
    }

    @Test
    void generatedTokenHeaderContainsKeyIdOfPublicJwk() {
        String token = jwtService.generateAccessToken(USER_ID, Role.USER);

        Jws<Claims> jws = Jwts.parser()
                .verifyWith(keyPair.getPublic())
                .build()
                .parseSignedClaims(token);

        assertThat(jws.getHeader().getKeyId()).isEqualTo(publicJwk.getId());
        assertThat(jws.getHeader().getAlgorithm()).isEqualTo("RS256");
    }

    @Test
    void parseTokenThrowsWhenTokenIsExpired() {
        JwtServiceImpl expiringService = new JwtServiceImpl(
                keyPair, publicJwk, Duration.ofSeconds(-1), REFRESH_EXPIRATION);
        String expiredToken = expiringService.generateAccessToken(USER_ID, Role.USER);

        assertThatThrownBy(() -> jwtService.parseToken(expiredToken))
                .isInstanceOf(ExpiredJwtException.class);
    }

    @Test
    void parseTokenThrowsWhenSignedWithAnotherKey() throws Exception {
        KeyPair otherKeyPair = rsaKeyConfig.rsaKeyPair();
        JwtServiceImpl otherService = new JwtServiceImpl(otherKeyPair,
                rsaKeyConfig.rsaPublicJwk(otherKeyPair), ACCESS_EXPIRATION, REFRESH_EXPIRATION);
        String forgedToken = otherService.generateAccessToken(USER_ID, Role.ADMIN);

        assertThatThrownBy(() -> jwtService.parseToken(forgedToken))
                .isInstanceOf(SignatureException.class);
    }

    @Test
    void parseTokenThrowsWhenTokenIsMalformed() {
        assertThatThrownBy(() -> jwtService.parseToken("not-a-jwt"))
                .isInstanceOf(MalformedJwtException.class);
    }

    private static Duration lifetimeOf(Claims claims) {
        return Duration.between(claims.getIssuedAt().toInstant(),
                claims.getExpiration().toInstant());
    }
}
