package com.auth_module.security;

import com.auth_module.entity.RefreshToken;
import com.auth_module.entity.User;
import com.auth_module.repository.RefreshTokenRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

@Service
public class JwtService {

    // ---------- Injected repository for refresh-token persistence ----------
    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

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
        if (extraClaims == null) {
            extraClaims = Map.of(); // avoid NPE
        }
        long now = System.currentTimeMillis();
        Date issuedAt = new Date(now);
        Date expiration = new Date(now + expiryMinutes * 60_000); // convert minutes to ms

        return Jwts.builder()
                .claims(extraClaims)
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
            return false; // token expired
        } catch (Exception e) {
            return false; // malformed or invalid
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
     * Create a refresh token for the given user, persist a HASH of it and return the RAW token.
     * Caller is responsible for setting this raw token in an HttpOnly cookie (recommended).
     */
    public String createRefreshTokenForUser(User user) {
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

    /**
     * Validate the raw refresh token (signature/expiry via JJWT) and ensure a matching DB record exists,
     * is not revoked and not expired. Returns the DB entity if valid.
     */
    public Optional<RefreshToken> validateRefreshToken(String rawToken) {
        try {
            // Verify signature & expiry (parseSignedClaims will throw on invalid/expired)
            Claims claims = Jwts.parser()
                    .verifyWith(getSigningKey())
                    .build()
                    .parseSignedClaims(rawToken)
                    .getPayload();

            // Hash raw token and find DB record
            String hash = hashToken(rawToken);
            Optional<RefreshToken> dbOpt = refreshTokenRepository.findByTokenHash(hash);
            if (dbOpt.isEmpty()) return Optional.empty();

            RefreshToken dbToken = dbOpt.get();

            // DB-level checks
            if (dbToken.isRevoked()) return Optional.empty();
            if (dbToken.getExpiresAt().isBefore(Instant.now())) return Optional.empty();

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

    /**
     * Rotate the provided DB refresh token: create a new token, persist it, mark the old token revoked and set replacedBy.
     * Returns the raw new refresh token (so the controller can set it in cookie).
     */
    public String rotateRefreshToken(RefreshToken oldToken) {
        User user = oldToken.getUser();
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

        oldToken.setRevoked(true);
        oldToken.setReplacedBy(newToken.getId());
        refreshTokenRepository.save(oldToken);

        return newRaw;
    }

    /**
     * Revoke a refresh token (mark revoked).
     */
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



