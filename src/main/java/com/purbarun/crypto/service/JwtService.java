package com.purbarun.crypto.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;

@Service
public class JwtService {

    // [VP-04] BAD: Secret hardcoded in source code -- visible to anyone with repository access.
    //         BAD: Predictable, non-random value -- weak against brute-force.
    //         BAD: Identical across dev, staging, and production environments.
    //         NOTE: JJWT enforces a 256-bit minimum for HS256, so this is exactly 32 chars.
    //               Meeting the minimum length does NOT make a hardcoded secret safe.
    private static final String SECRET = "weak-hardcoded-jwt-secret-key-32";

    private SecretKey signingKey() {
        return Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));
    }

    // [VP-05] BAD: No expiry (no .expiration(...) set) -- token is valid forever once issued.
    public String generateToken(String username) {
        return Jwts.builder()
                .subject(username)
                .signWith(signingKey())   // defaults to HS256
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
