package com.webshield.protectedapp.controller;

import com.webshield.protectedapp.dto.RegisterRequest;
import com.webshield.protectedapp.dto.LoginRequest;
import com.webshield.protectedapp.service.AuthService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        try {
            authService.register(request);
            return ResponseEntity.ok(Map.of("message", "Registration successful."));
        } catch (IllegalArgumentException exception) {
            return ResponseEntity.badRequest().body(Map.of("error", exception.getMessage()));
        }
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest servletRequest) {
        try {
            Map<String, Object> user = authService.login(request);

            HttpSession oldSession = servletRequest.getSession(false);
            if (oldSession != null) {
                oldSession.invalidate();
            }

            HttpSession session = servletRequest.getSession(true);
            session.setAttribute("userId", user.get("userId"));
            session.setAttribute("username", user.get("username"));

            return ResponseEntity.ok(Map.of(
                "message", "Login successful.",
                "user", user
            ));
        } catch (IllegalArgumentException exception) {
            return ResponseEntity.status(401).body(Map.of("error", exception.getMessage()));
        }
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpSession session) {
        session.invalidate();
        return ResponseEntity.ok(Map.of("message", "Logged out successfully."));
    }

    @GetMapping("/me")
    public ResponseEntity<?> currentUser(HttpSession session) {
        Object userId = session.getAttribute("userId");
        if (userId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required."));
        }
        return ResponseEntity.ok(Map.of(
            "userId", userId,
            "username", session.getAttribute("username")
        ));
    }
}
