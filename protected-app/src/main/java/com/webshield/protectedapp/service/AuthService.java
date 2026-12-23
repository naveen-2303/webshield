package com.webshield.protectedapp.service;

import com.webshield.protectedapp.dto.RegisterRequest;
import com.webshield.protectedapp.dto.LoginRequest;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;

@Service
public class AuthService {

    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;

    public AuthService(JdbcTemplate jdbc, BCryptPasswordEncoder encoder) {
        this.jdbc = jdbc;
        this.encoder = encoder;
    }

    @Transactional
    public void register(RegisterRequest request) {
        try {
            jdbc.update("""
                INSERT INTO APP_USERS (username, email, password_hash)
                VALUES (?, ?, ?)
                """,
                request.username(),
                request.email(),
                encoder.encode(request.password())
            );

            Long userId = jdbc.queryForObject(
                "SELECT user_id FROM APP_USERS WHERE username = ?",
                Long.class,
                request.username()
            );

            jdbc.update("""
                INSERT INTO USER_PROFILES (user_id, full_name)
                VALUES (?, ?)
                """,
                userId,
                request.fullName()
            );

        } catch (DuplicateKeyException exception) {
            throw new IllegalArgumentException(
                "Username or email is already registered."
            );
        }
    }

    public Map<String, Object> login(LoginRequest request) {
        var users = jdbc.queryForList("""
            SELECT user_id, username, password_hash
            FROM APP_USERS
            WHERE username = ?
            """, request.username());

        if (users.isEmpty()) {
            throw new IllegalArgumentException("Invalid username or password.");
        }

        Map<String, Object> user = users.get(0);

        if (!encoder.matches(
                request.password(),
                (String) user.get("password_hash"))) {
            throw new IllegalArgumentException("Invalid username or password.");
        }

        return Map.of(
            "userId", user.get("user_id"),
            "username", user.get("username")
        );
    }

    public Map<String, Object> getProfile(Long userId) {
        var profiles = jdbc.queryForList("""
            SELECT u.user_id, u.username, u.email,
                   p.full_name, p.phone, p.address
            FROM APP_USERS u
            LEFT JOIN USER_PROFILES p ON u.user_id = p.user_id
            WHERE u.user_id = ?
            """, userId);

        if (profiles.isEmpty()) {
            throw new IllegalArgumentException("User profile not found.");
        }

        return profiles.get(0);
    }
}
