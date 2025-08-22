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
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Date;
import java.util.Optional;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    private static final String REFRESH_COOKIE = "refresh_token";
    private static final String REFRESH_COOKIE_PATH = "/api/auth/refresh";

    private static final Role DEFAULT_SIGNUP_ROLE = Role.USER;

    public AuthResponse register(RegisterRequest request, HttpServletResponse response) {
        if (userRepository.findByUsername(request.getUsername()).isPresent()
                || userRepository.findByEmail(request.getEmail()).isPresent()) {
            throw new IllegalArgumentException("Username or email already exists");
        }

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .roles(Set.of(DEFAULT_SIGNUP_ROLE))
                .build();

        userRepository.save(user);

        return generateTokensAndSetCookie(user, response);
    }

    public AuthResponse login(AuthRequest request, HttpServletResponse response) {
        String usernameOrEmail = request.getUsernameOrEmail();
        Optional<User> userOpt = userRepository.findByUsernameOrEmail(usernameOrEmail, usernameOrEmail);

        if (userOpt.isEmpty() || !passwordEncoder.matches(request.getPassword(), userOpt.get().getPassword())) {
            throw new IllegalArgumentException("Invalid credentials");
        }

        return generateTokensAndSetCookie(userOpt.get(), response);
    }

    public AuthResponse refresh(String rawRefresh, HttpServletResponse response) {
        if (rawRefresh == null || rawRefresh.isBlank()) {
            throw new IllegalArgumentException("Missing refresh token");
        }

        Optional<RefreshToken> dbTokenOpt = jwtService.validateRefreshToken(rawRefresh);
        if (dbTokenOpt.isEmpty()) {
            clearRefreshCookie(response);
            throw new IllegalArgumentException("Invalid refresh token");
        }

        RefreshToken dbToken = dbTokenOpt.get();
        String newRawRefresh = jwtService.rotateRefreshToken(dbToken);
        String username = dbToken.getUser().getUsername();
        String newAccess = jwtService.generateAccessToken(username);

        Date accessExpiry = jwtService.extractClaim(newAccess, Claims::getExpiration);
        long expiresInSeconds = Math.max(0L, (accessExpiry.getTime() - System.currentTimeMillis()) / 1000L);

        Date refreshExpiry = jwtService.extractClaim(newRawRefresh, Claims::getExpiration);
        long refreshMaxAgeSeconds = Math.max(0L, (refreshExpiry.getTime() - System.currentTimeMillis()) / 1000L);

        ResponseCookie cookie = ResponseCookie.from(REFRESH_COOKIE, newRawRefresh)
                .httpOnly(true)
                .secure(true)
                .path(REFRESH_COOKIE_PATH)
                .maxAge(Duration.ofSeconds(refreshMaxAgeSeconds))
                .sameSite("Strict")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());

        return AuthResponse.builder()
                .token(newAccess)
                .tokenType("Bearer")
                .expiresIn(expiresInSeconds)
                .build();
    }

    public void logout(String rawRefresh, HttpServletResponse response) {
        if (rawRefresh != null && !rawRefresh.isBlank()) {
            jwtService.validateRefreshToken(rawRefresh).ifPresent(rt -> jwtService.revokeRefreshToken(rt));
        }
        clearRefreshCookie(response);
    }

    // ---------------- Helper ----------------
    private void clearRefreshCookie(HttpServletResponse response) {
        ResponseCookie clear = ResponseCookie.from(REFRESH_COOKIE, "")
                .httpOnly(true)
                .secure(true)
                .path(REFRESH_COOKIE_PATH)
                .maxAge(0)
                .sameSite("Strict")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, clear.toString());
    }

    private AuthResponse generateTokensAndSetCookie(User user, HttpServletResponse response) {
        String accessToken = jwtService.generateAccessToken(user.getUsername());
        String rawRefresh = jwtService.createRefreshTokenForUser(user);

        Date accessExpiry = jwtService.extractClaim(accessToken, Claims::getExpiration);
        long accessExpiresInSec = Math.max(0L, (accessExpiry.getTime() - System.currentTimeMillis()) / 1000L);

        Date refreshExpiry = jwtService.extractClaim(rawRefresh, Claims::getExpiration);
        long refreshMaxAgeSeconds = Math.max(0L, (refreshExpiry.getTime() - System.currentTimeMillis()) / 1000L);

        ResponseCookie cookie = ResponseCookie.from(REFRESH_COOKIE, rawRefresh)
                .httpOnly(true)
                .secure(true)
                .path(REFRESH_COOKIE_PATH)
                .maxAge(Duration.ofSeconds(refreshMaxAgeSeconds))
                .sameSite("Strict")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());

        return AuthResponse.builder()
                .token(accessToken)
                .tokenType("Bearer")
                .expiresIn(accessExpiresInSec)
                .build();
    }
}

