package com.webshield.protectedapp.admin.controller;

import com.webshield.protectedapp.admin.dto.AdminLoginRequest;
import com.webshield.protectedapp.admin.dto.RuleUpdateRequest;
import com.webshield.protectedapp.admin.service.AdminService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final AdminService adminService;

    public AdminController(AdminService adminService) {
        this.adminService = adminService;
    }

    private String getAdmin(HttpServletRequest request) {
        HttpSession session = request.getSession(false);

        if (session == null) return null;

        Object username = session.getAttribute("adminUsername");
        return username instanceof String ? (String) username : null;
    }

    private ResponseEntity<Map<String, Object>> unauthorized() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
            .body(Map.of("error", "Administrator authentication required."));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(
            @Valid @RequestBody AdminLoginRequest body,
            HttpServletRequest request) {

        if (!adminService.authenticate(body.username(), body.password())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("error", "Invalid administrator credentials."));
        }

        HttpSession oldSession = request.getSession(false);
        if (oldSession != null) oldSession.invalidate();

        HttpSession session = request.getSession(true);
        session.setAttribute("adminUsername", body.username());
        session.setMaxInactiveInterval(20 * 60);

        adminService.audit(body.username(), "ADMIN_LOGIN", "Administrator logged in.");

        return ResponseEntity.ok(Map.of(
            "message", "Administrator login successful.",
            "username", body.username()
        ));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request) {
        String admin = getAdmin(request);

        if (admin == null) return unauthorized();

        adminService.audit(admin, "ADMIN_LOGOUT", "Administrator logged out.");

        request.getSession(false).invalidate();

        return ResponseEntity.ok(Map.of("message", "Logged out successfully."));
    }

    @GetMapping("/me")
    public ResponseEntity<?> me(HttpServletRequest request) {
        String admin = getAdmin(request);

        if (admin == null) return unauthorized();

        return ResponseEntity.ok(Map.of(
            "authenticated", true,
            "username", admin
        ));
    }

    @GetMapping("/stats")
    public ResponseEntity<?> stats(HttpServletRequest request) {
        if (getAdmin(request) == null) return unauthorized();
        return ResponseEntity.ok(adminService.getStats());
    }

    @GetMapping("/events")
    public ResponseEntity<?> events(
            @RequestParam(required = false) String threat,
            @RequestParam(required = false) String action,
            @RequestParam(defaultValue = "100") int limit,
            HttpServletRequest request) {

        if (getAdmin(request) == null) return unauthorized();

        if (limit < 1 || limit > 500) {
            return ResponseEntity.badRequest()
                .body(Map.of("error", "Limit must be between 1 and 500."));
        }

        return ResponseEntity.ok(adminService.getEvents(threat, action, limit));
    }

    @GetMapping("/rules")
    public ResponseEntity<?> rules(HttpServletRequest request) {
        if (getAdmin(request) == null) return unauthorized();
        return ResponseEntity.ok(adminService.getRules());
    }

    @PutMapping("/rules/{id}")
    public ResponseEntity<?> updateRule(
            @PathVariable Long id,
            @Valid @RequestBody RuleUpdateRequest body,
            HttpServletRequest request) {

        String admin = getAdmin(request);
        if (admin == null) return unauthorized();

        try {
            adminService.updateRule(
                id, body.threshold(), body.enabled(), admin
            );

            return ResponseEntity.ok(Map.of(
                "message", "Detection rule updated successfully."
            ));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest()
                .body(Map.of("error", ex.getMessage()));
        }
    }

    @GetMapping("/blocks")
    public ResponseEntity<?> blocks(HttpServletRequest request) {
        if (getAdmin(request) == null) return unauthorized();
        return ResponseEntity.ok(adminService.getBlockedClients());
    }

    @PostMapping("/blocks/{id}/unblock")
    public ResponseEntity<?> unblock(
            @PathVariable Long id,
            HttpServletRequest request) {

        String admin = getAdmin(request);
        if (admin == null) return unauthorized();

        try {
            adminService.unblockClient(id, admin);

            return ResponseEntity.ok(Map.of(
                "message", "IP block deactivated successfully."
            ));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest()
                .body(Map.of("error", ex.getMessage()));
        }
    }

    @GetMapping("/audit-logs")
    public ResponseEntity<?> auditLogs(
            @RequestParam(defaultValue = "100") int limit,
            HttpServletRequest request) {

        if (getAdmin(request) == null) return unauthorized();

        if (limit < 1 || limit > 500) {
            return ResponseEntity.badRequest()
                .body(Map.of("error", "Limit must be between 1 and 500."));
        }

        return ResponseEntity.ok(adminService.getAuditLogs(limit));
    }
}