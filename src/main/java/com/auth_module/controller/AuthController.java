package com.auth_module.controller;

import com.auth_module.dto.AuthRequest;
import com.auth_module.dto.AuthResponse;
import com.auth_module.dto.RegisterRequest;
import com.auth_module.service.AuthService;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@RequestBody RegisterRequest request,
                                                 HttpServletResponse response) {
        return ResponseEntity.ok(authService.register(request, response));
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody AuthRequest request,
                                              HttpServletResponse response) {
        return ResponseEntity.ok(authService.login(request, response));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(@CookieValue(name = "refresh_token", required = false) String rawRefresh,
                                                HttpServletResponse response) {
        return ResponseEntity.ok(authService.refresh(rawRefresh, response));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@CookieValue(name = "refresh_token", required = false) String rawRefresh,
                                       HttpServletResponse response) {
        authService.logout(rawRefresh, response);
        return ResponseEntity.noContent().build();
    }
}
