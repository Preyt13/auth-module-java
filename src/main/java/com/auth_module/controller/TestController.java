package com.auth_module.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/test")
public class TestController {

    /**
     * A simple endpoint that requires authentication.
     * Any valid access token should grant access.
     */
    @GetMapping("/secured")
    public ResponseEntity<String> securedEndpoint() {
        return ResponseEntity.ok("{\"message\": \"You have accessed a secured endpoint!\"}");
    }

    /**
     * An endpoint that requires the 'ADMIN' role.
     * Useful for testing RBAC with your Role enum.
     */
    @GetMapping("/admin-only")
    @PreAuthorize("hasRole('ADMIN')") // This checks for 'ROLE_ADMIN' authority
    public ResponseEntity<String> adminEndpoint() {
        return ResponseEntity.ok("{\"message\": \"Hello, Admin!\"}");
    }

    /**
     * An endpoint that requires the 'USER' role.
     */
    @GetMapping("/user-only")
    @PreAuthorize("hasRole('USER')") // This checks for 'ROLE_USER' authority
    public ResponseEntity<String> userEndpoint() {
        return ResponseEntity.ok("{\"message\": \"Hello, User!\"}");
    }

    /**
     * A public endpoint for health checks or to verify the service is running.
     */
    @GetMapping("/public")
    public ResponseEntity<String> publicEndpoint() {
        return ResponseEntity.ok("{\"message\": \"This is a public endpoint.\"}");
    }
}