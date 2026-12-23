package com.webshield.gateway.service;

import jakarta.annotation.PostConstruct;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class ClientProtectionService {

    private final JdbcTemplate jdbc;

    public ClientProtectionService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostConstruct
    public void initialize() {
        jdbc.execute("""
            CREATE TABLE IF NOT EXISTS LOGIN_ATTEMPTS (
                client_ip VARCHAR(45) PRIMARY KEY,
                failed_attempts INT NOT NULL DEFAULT 0,
                window_started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """);
    }

    public boolean isBlocked(String ip) {
        if (ip == null || ip.isBlank() || "UNKNOWN".equals(ip)) {
            return false;
        }

        jdbc.update("""
            UPDATE BLOCKED_CLIENTS
            SET active = FALSE
            WHERE client_ip = ?
              AND active = TRUE
              AND expires_at IS NOT NULL
              AND expires_at <= CURRENT_TIMESTAMP
        """, ip);

        Integer count = jdbc.queryForObject("""
            SELECT COUNT(*) FROM BLOCKED_CLIENTS
            WHERE client_ip = ?
              AND active = TRUE
              AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
        """, Integer.class, ip);

        return count != null && count > 0;
    }

    public int recordFailedLogin(String ip) {
        if (ip == null || ip.isBlank() || "UNKNOWN".equals(ip)) {
            return 0;
        }

        jdbc.update("""
            INSERT INTO LOGIN_ATTEMPTS
                (client_ip, failed_attempts, window_started_at, last_attempt_at)
            VALUES (?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            ON DUPLICATE KEY UPDATE
                failed_attempts = IF(
                    window_started_at < DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 5 MINUTE),
                    1,
                    failed_attempts + 1
                ),
                window_started_at = IF(
                    window_started_at < DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 5 MINUTE),
                    CURRENT_TIMESTAMP,
                    window_started_at
                ),
                last_attempt_at = CURRENT_TIMESTAMP
        """, ip);

        Integer attempts = jdbc.queryForObject(
            "SELECT failed_attempts FROM LOGIN_ATTEMPTS WHERE client_ip = ?",
            Integer.class, ip);

        int count = attempts == null ? 0 : attempts;

        if (count >= 5) {
            jdbc.update("""
                UPDATE BLOCKED_CLIENTS
                SET active = FALSE
                WHERE client_ip = ?
                  AND active = TRUE
                  AND expires_at IS NOT NULL
                  AND expires_at <= CURRENT_TIMESTAMP
            """, ip);

            Integer existing = jdbc.queryForObject("""
                SELECT COUNT(*) FROM BLOCKED_CLIENTS
                WHERE client_ip = ?
                  AND active = TRUE
                  AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
            """, Integer.class, ip);

            if (existing == null || existing == 0) {
                jdbc.update("""
                    INSERT INTO BLOCKED_CLIENTS
                        (client_ip, reason, expires_at, active)
                    VALUES (?, ?, DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 15 MINUTE), TRUE)
                """, ip, "Automatic block: 5 failed login attempts within 5 minutes");
            }
        }

        return count;
    }

    public void clearLoginAttempts(String ip) {
        if (ip != null && !ip.isBlank()) {
            jdbc.update("DELETE FROM LOGIN_ATTEMPTS WHERE client_ip = ?", ip);
        }
    }
}