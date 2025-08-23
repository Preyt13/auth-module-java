package com.auth_module.service;

import com.auth_module.dto.AuthRequest;
import com.auth_module.dto.AuthResponse;
import com.auth_module.dto.RegisterRequest;
import com.auth_module.entity.RefreshToken;
import com.auth_module.entity.Role;
import com.auth_module.entity.User;
import com.auth_module.repository.UserRepository;
import com.auth_module.security.JwtService;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;

@Service
@Slf4j // NEW: Added logging
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    private static final String REFRESH_COOKIE = "refresh_token";
    private static final String REFRESH_COOKIE_PATH = "/api/auth"; 
    private static final Role DEFAULT_SIGNUP_ROLE = Role.USER;

    @Transactional
    public AuthResponse register(RegisterRequest request, HttpServletResponse response) {
        // Check for existing user (username or email)
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException("Username already exists");
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email already exists");
        }

        // Create and save new user
        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword())) // Encode password!
                .roles(Set.of(DEFAULT_SIGNUP_ROLE))
                .build();

        userRepository.save(user);
        log.info("User registered successfully: {}", user.getUsername());

        return generateTokensAndSetCookie(user, response);
    }

    @Transactional
    public AuthResponse login(AuthRequest request, HttpServletResponse response) {
        String usernameOrEmail = request.getUsernameOrEmail();
        Optional<User> userOpt = userRepository.findByUsernameOrEmail(usernameOrEmail, usernameOrEmail);

        // Validate credentials
        if (userOpt.isEmpty()) {
            log.warn("Login failed: User not found with identifier: {}", usernameOrEmail);
            throw new BadCredentialsException("Invalid credentials");
        }
        User user = userOpt.get();
        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            log.warn("Login failed: Invalid password for user: {}", user.getUsername());
            throw new BadCredentialsException("Invalid credentials");
        }

        log.info("User logged in successfully: {}", user.getUsername());
        return generateTokensAndSetCookie(user, response);
    }

    @Transactional
    public AuthResponse refresh(String rawRefresh, HttpServletResponse response) {
        if (rawRefresh == null || rawRefresh.isBlank()) {
            throw new IllegalArgumentException("Missing refresh token");
        }

        // 1. Validate the incoming refresh token
        Optional<RefreshToken> dbTokenOpt = jwtService.validateRefreshToken(rawRefresh);
        if (dbTokenOpt.isEmpty()) {
            log.warn("Refresh failed: Invalid or revoked refresh token");
            clearRefreshCookie(response);
            throw new BadCredentialsException("Invalid refresh token");
        }
        RefreshToken dbToken = dbTokenOpt.get();
        String username = dbToken.getUser().getUsername();

        // 2. GENERATE NEW ACCESS TOKEN 
        String newAccessToken = jwtService.generateAccessToken(username);
        long expiresInSeconds = calculateTokenExpirySeconds(newAccessToken);

        // 3. ROTATE THE REFRESH TOKEN 
        String newRawRefreshToken;
        try {
            newRawRefreshToken = jwtService.rotateRefreshToken(dbToken);
        } catch (Exception e) {
            log.error("Critical: Refresh token rotation failed for user: {}", username, e);
            throw new RuntimeException("Token rotation failed", e);
        }

        // 4. Set the new refresh token in the cookie
        long refreshMaxAgeSeconds = calculateTokenExpirySeconds(newRawRefreshToken);
        setRefreshTokenCookie(response, newRawRefreshToken, refreshMaxAgeSeconds);

        log.info("Token refresh successful for user: {}", username);
        return AuthResponse.builder()
                .token(newAccessToken)
                .expiresIn(expiresInSeconds)
                .build();
    }

    @Transactional
    public void logout(String rawRefresh, HttpServletResponse response) {
        if (rawRefresh != null && !rawRefresh.isBlank()) {
            // Find and revoke the specific token provided
            jwtService.validateRefreshToken(rawRefresh).ifPresent(token -> {
                jwtService.revokeRefreshToken(token);
                log.info("User logged out via token revocation: {}", token.getUser().getUsername());
            });
        }
        //clear the cookie from the client's browser
        clearRefreshCookie(response);
    }

    // ---------------- Helper Methods ----------------
    private void clearRefreshCookie(HttpServletResponse response) {
        ResponseCookie clearCookie = ResponseCookie.from(REFRESH_COOKIE, "")
                .httpOnly(true)
                .secure(true)
                .path(REFRESH_COOKIE_PATH)
                .maxAge(0)
                .sameSite("Strict")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, clearCookie.toString());
    }

    private AuthResponse generateTokensAndSetCookie(User user, HttpServletResponse response) {
        String accessToken = jwtService.generateAccessToken(user.getUsername());
        String rawRefreshToken = jwtService.createRefreshTokenForUser(user); // revokes all previous tokens

        long accessExpiresInSec = calculateTokenExpirySeconds(accessToken);
        long refreshMaxAgeSeconds = calculateTokenExpirySeconds(rawRefreshToken);

        setRefreshTokenCookie(response, rawRefreshToken, refreshMaxAgeSeconds);

        return AuthResponse.builder()
                .token(accessToken)
                .expiresIn(accessExpiresInSec)
                .build();
    }

    private long calculateTokenExpirySeconds(String token) {
        java.util.Date expiry = jwtService.extractClaim(token, claims -> claims.getExpiration());
        return Math.max(0L, (expiry.getTime() - System.currentTimeMillis()) / 1000L);
    }

    private void setRefreshTokenCookie(HttpServletResponse response, String tokenValue, long maxAgeSeconds) {
        ResponseCookie cookie = ResponseCookie.from(REFRESH_COOKIE, tokenValue)
                .httpOnly(true)
                .secure(true)
                .path(REFRESH_COOKIE_PATH)
                .maxAge(Duration.ofSeconds(maxAgeSeconds))
                .sameSite("Strict")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }
}