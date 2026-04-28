package com.itk.JwtAuth.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class RoleBasedController {

    @GetMapping("/public/test")
    public ResponseEntity<?> publicEndpoint() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "Public endpoint - no auth required");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/user/profile")
    @PreAuthorize("hasAnyRole('USER', 'MODERATOR', 'SUPER_ADMIN')")
    public ResponseEntity<?> userProfile() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "User profile accessed");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/moderator/panel")
    @PreAuthorize("hasAnyRole('MODERATOR', 'SUPER_ADMIN')")
    public ResponseEntity<?> moderatorPanel() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "Moderator panel accessed");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/admin/panel")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<?> adminPanel() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "Admin panel accessed");
        return ResponseEntity.ok(response);
    }
}