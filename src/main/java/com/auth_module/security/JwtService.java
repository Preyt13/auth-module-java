package com.auth_module.security;

import com.auth_module.entity.RefreshToken;
import com.auth_module.entity.User;
import com.auth_module.repository.RefreshTokenRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;

@Service
@RequiredArgsConstructor 
public class JwtService {

    private final RefreshTokenRepository refreshTokenRepository; 

    @Value("${jwt.secret}")
    private String secret;

    @Value("${jwt.access-token.expiration-minutes}")
    private long accessTokenExpiry;

    @Value("${jwt.refresh-token.expiration-minutes}")
    private long refreshTokenExpiry;

    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    // ---------------- ACCESS TOKEN ----------------
    public String generateAccessToken(String username, Map<String, Object> extraClaims) {
        return buildToken(username, extraClaims, accessTokenExpiry);
    }
    public String generateAccessToken(String username) {
        return generateAccessToken(username, Map.of());
    }

    // ---------------- REFRESH TOKEN ----------------
    public String generateRefreshToken(String username, Map<String, Object> extraClaims) {
        return buildToken(username, extraClaims, refreshTokenExpiry);
    }
    public String generateRefreshToken(String username) {
        return generateRefreshToken(username, Map.of());
    }

    // ---------------- CORE BUILDER ----------------
    private String buildToken(String username, Map<String, Object> extraClaims, long expiryMinutes) {
        // Use a modifiable map and ensure a unique JTI to prevent hash collisions
        Map<String, Object> claims = new HashMap<>();
        if (extraClaims != null) {
            claims.putAll(extraClaims);
        }
        // CRITICAL: Added a unique identifier to prevent identical tokens
        claims.putIfAbsent("jti", UUID.randomUUID().toString());

        long now = System.currentTimeMillis();
        Date issuedAt = new Date(now);
        Date expiration = new Date(now + (expiryMinutes * 60_000L));

        return Jwts.builder()
                .claims(claims)
                .subject(username)
                .issuedAt(issuedAt)
                .expiration(expiration)
                .signWith(getSigningKey())
                .compact();
    }

    // ---------------- EXTRACTION & VALIDATION ----------------
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }
    public boolean isTokenValid(String token, String expectedUsername) {
        try {
            String username = extractUsername(token);
            return username.equals(expectedUsername) && !isTokenExpired(token);
        } catch (ExpiredJwtException e) {
            return false;
        } catch (Exception e) {
            return false;
        }
    }
    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }
    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    // =========================
    // Refresh-token helpers
    // =========================

    /**
     * Revokes ALL active refresh tokens for a user. Enforces "one active token" policy.
     */
    @Transactional
    public void revokeAllUserRefreshTokens(User user) {
        List<RefreshToken> activeUserTokens = refreshTokenRepository.findAllByUserAndRevokedFalse(user);
        activeUserTokens.forEach(token -> token.setRevoked(true));
        refreshTokenRepository.saveAll(activeUserTokens);
    }

    @Transactional
    public String createRefreshTokenForUser(User user) {
        // ENFORCE "ONE TOKEN" STRATEGY: Revoke all existing tokens first
        revokeAllUserRefreshTokens(user);

        String rawRefresh = generateRefreshToken(user.getUsername());
        String hash = hashToken(rawRefresh);

        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(refreshTokenExpiry * 60);

        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .tokenHash(hash)
                .issuedAt(now)
                .expiresAt(expiresAt)
                .revoked(false)
                .build();

        refreshTokenRepository.save(refreshToken);
        return rawRefresh;
    }

    public Optional<RefreshToken> validateRefreshToken(String rawToken) {
        try {
            // JJWT validates signature and expiry. Throws ExpiredJwtException if expired.
            Claims claims = Jwts.parser()
                    .verifyWith(getSigningKey())
                    .build()
                    .parseSignedClaims(rawToken)
                    .getPayload();

            String hash = hashToken(rawToken);
            Optional<RefreshToken> dbOpt = refreshTokenRepository.findByTokenHash(hash);
            if (dbOpt.isEmpty()) return Optional.empty();

            RefreshToken dbToken = dbOpt.get();

            // DB-level checks (JJWT already checked expiry)
            if (dbToken.isRevoked()) return Optional.empty();

            // Subject must match user
            String subject = claims.getSubject();
            if (!subject.equals(dbToken.getUser().getUsername())) return Optional.empty();

            return Optional.of(dbToken);
        } catch (ExpiredJwtException e) {
            return Optional.empty();
        } catch (JwtException e) {
            return Optional.empty();
        }
    }

    @Transactional
    public String rotateRefreshToken(RefreshToken oldToken) {
        // Load the token with its relationships to avoid LazyInitializationException
        RefreshToken managedOldToken = refreshTokenRepository.findByTokenHashWithReplacement(oldToken.getTokenHash())
                .orElseThrow(() -> new JwtException("Token not found during rotation"));

        User user = managedOldToken.getUser();

        // ENFORCE "ONE TOKEN" STRATEGY: Revoke all existing tokens (including the current one) before creating a new one.
        revokeAllUserRefreshTokens(user);

        String newRaw = generateRefreshToken(user.getUsername());
        String newHash = hashToken(newRaw);

        Instant now = Instant.now();
        Instant newExpires = now.plusSeconds(refreshTokenExpiry * 60);

        RefreshToken newToken = RefreshToken.builder()
                .user(user)
                .tokenHash(newHash)
                .issuedAt(now)
                .expiresAt(newExpires)
                .revoked(false)
                .build();

        refreshTokenRepository.save(newToken);

        // Link the old token to the new one for audit purposes
        managedOldToken.setReplacedByToken(newToken); 
        managedOldToken.setRevoked(true); 
        refreshTokenRepository.save(managedOldToken);

        return newRaw;
    }

    public void revokeRefreshToken(RefreshToken token) {
        token.setRevoked(true);
        refreshTokenRepository.save(token);
    }

    // -------------------
    // Token hashing utility (SHA-256 hex)
    // -------------------
    private String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hashed.length * 2);
            for (byte b : hashed) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("Unable to hash token", e);
        }
    }
}