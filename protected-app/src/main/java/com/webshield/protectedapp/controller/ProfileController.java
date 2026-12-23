package com.webshield.protectedapp.controller;

import com.webshield.protectedapp.service.AuthService;

import jakarta.servlet.http.HttpSession;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
public class ProfileController {

    private final AuthService authService;

    public ProfileController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/api/profile")
    public ResponseEntity<?> profile(HttpSession session) {
        Object userId = session.getAttribute("userId");

        if (userId == null) {
            return ResponseEntity.status(401).body(
                Map.of("error", "Please login first.")
            );
        }

        return ResponseEntity.ok(
            authService.getProfile(((Number) userId).longValue())
        );
    }
}
