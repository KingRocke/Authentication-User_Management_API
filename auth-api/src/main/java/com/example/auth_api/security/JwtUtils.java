package com.example.auth_api.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

@Slf4j
@Component
public class JwtUtils {

    // @Value reads values from application.properties
    // Spring injects the jwt.secret value here automatically
    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration}")
    private int jwtExpirationMs;

    // Convert our plain string secret into a cryptographic key
    // SecretKey is what the JWT library uses to sign tokens
    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(jwtSecret.getBytes());
    }

    // ── GENERATE TOKEN ────────────────────────────────────────────────────
    public String generateToken(Authentication authentication) {

        // Get the logged-in user's details from the authentication object
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        // Extract role names to embed in the token
        List<String> roles = userDetails.getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        Date now = new Date();
        Date expiry = new Date(now.getTime() + jwtExpirationMs);

        return Jwts.builder()
                // 'subject' = who this token belongs to
                .subject(userDetails.getUsername())
                // Custom claim — we store roles inside the token
                // This means we can check roles WITHOUT hitting the DB
                .claim("roles", roles)
                // When the token was created
                .issuedAt(now)
                // When the token expires (24 hours from now)
                .expiration(expiry)
                // Sign with our secret key — this creates the tamper-proof signature
                .signWith(getSigningKey())
                .compact(); // builds the final token string
    }

    // ── EXTRACT USERNAME FROM TOKEN ───────────────────────────────────────
    public String getUsernameFromToken(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())  // verify signature first
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();                // returns the username we set above
    }

    // ── VALIDATE TOKEN ────────────────────────────────────────────────────
    // Returns true if the token is valid, false if it's expired or tampered
    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(getSigningKey())
                    .build()
                    .parseSignedClaims(token);
            return true; // no exception = token is valid

        } catch (MalformedJwtException e) {
            log.error("Invalid JWT token: {}", e.getMessage());
        } catch (ExpiredJwtException e) {
            log.error("JWT token is expired: {}", e.getMessage());
        } catch (UnsupportedJwtException e) {
            log.error("JWT token is unsupported: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            log.error("JWT claims string is empty: {}", e.getMessage());
        }
        return false;
    }
}
