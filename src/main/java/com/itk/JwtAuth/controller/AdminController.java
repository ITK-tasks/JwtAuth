package com.itk.JwtAuth.controller;

import com.itk.JwtAuth.service.AuthService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('SUPER_ADMIN')")
public class AdminController {

    private final AuthService authService;

    public AdminController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/unlock/{userId}")
    public ResponseEntity<?> unlockAccount(@PathVariable Long userId) {
        authService.unlockAccount(userId);
        Map<String, String> response = new HashMap<>();
        response.put("message", "Account unlocked successfully");
        return ResponseEntity.ok(response);
    }
}