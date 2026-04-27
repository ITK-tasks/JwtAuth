package com.itk.JwtAuth.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
public class UserController {

    @GetMapping("/api/public/test")
    public ResponseEntity<?> publicEndpoint() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "Public endpoint - no auth required");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/auth/test")
    public ResponseEntity<?> authEndpoint() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "Auth endpoint - authentication required");
        return ResponseEntity.ok(response);
    }
}