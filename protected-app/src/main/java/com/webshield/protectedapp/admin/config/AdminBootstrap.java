package com.webshield.protectedapp.admin.config;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class AdminBootstrap implements ApplicationRunner {

    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;

    public AdminBootstrap(JdbcTemplate jdbc, BCryptPasswordEncoder encoder) {
        this.jdbc = jdbc;
        this.encoder = encoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        String username = System.getenv("WEBSHIELD_ADMIN_USERNAME");
        String password = System.getenv("WEBSHIELD_ADMIN_PASSWORD");

        if (username == null || username.isBlank()
                || password == null || password.length() < 12) {
            System.out.println(
                "ADMIN BOOTSTRAP SKIPPED: Configure admin username and a password of at least 12 characters."
            );
            return;
        }

        Integer count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM ADMIN_USERS WHERE username = ?",
            Integer.class,
            username
        );

        if (count != null && count == 0) {
            jdbc.update(
                "INSERT INTO ADMIN_USERS (username, password_hash) VALUES (?, ?)",
                username, encoder.encode(password)
            );

            System.out.println("WebShield initial administrator account created.");
        } else {
            System.out.println("WebShield administrator account already exists.");
        }
    }
}