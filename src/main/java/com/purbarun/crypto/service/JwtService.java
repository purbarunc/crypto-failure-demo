package com.purbarun.crypto.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

@Service
public class JwtService {

    // FIX VP-04: Secret is NOT hardcoded -- read from environment variable at runtime.
    //            Set via: export JWT_SECRET=$(openssl rand -base64 32)
    //            Falls back to a demo default if JWT_SECRET env var is absent (see application.properties).
    @Value("${app.jwt.secret}")
    private String secret;

    // FIX VP-04: Fail fast at startup if the configured secret is too short.
    //            Prevents deploying with a weak or empty secret.
    @PostConstruct
    void validateSecret() {
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException(
                "[VP-04 Fix] app.jwt.secret must be at least 32 characters. " +
                "Set the JWT_SECRET environment variable to a cryptographically random value.");
        }
    }

    private SecretKey signingKey() {
        return Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    // FIX VP-05: Token expires in 1 hour -- stolen tokens have a limited blast radius.
    public String generateToken(String username) {
        return Jwts.builder()
                .subject(username)
                .expiration(Date.from(Instant.now().plusSeconds(3600)))   // 1-hour expiry
                .signWith(signingKey())
                .compact();
    }

    public String extractUsername(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(signingKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return claims.getSubject();
    }
}
