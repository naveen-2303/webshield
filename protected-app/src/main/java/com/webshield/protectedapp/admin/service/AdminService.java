package com.webshield.protectedapp.admin.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.*;

@Service
public class AdminService {

    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;

    public AdminService(JdbcTemplate jdbc, BCryptPasswordEncoder encoder) {
        this.jdbc = jdbc;
        this.encoder = encoder;
    }

    public boolean authenticate(String username, String password) {
        try {
            Map<String, Object> admin = jdbc.queryForMap(
                "SELECT username, password_hash FROM ADMIN_USERS WHERE username = ?",
                username
            );

            return encoder.matches(password, (String) admin.get("password_hash"));
        } catch (org.springframework.dao.EmptyResultDataAccessException ex) {
            return false;
        }
    }

    public Map<String, Object> getStats() {
        Map<String, Object> stats = new LinkedHashMap<>();

        stats.put("totalEvents",
            jdbc.queryForObject("SELECT COUNT(*) FROM SECURITY_EVENTS", Long.class));

        stats.put("blockedEvents",
            jdbc.queryForObject("SELECT COUNT(*) FROM SECURITY_EVENTS WHERE action='BLOCK'", Long.class));

        stats.put("flaggedEvents",
            jdbc.queryForObject("SELECT COUNT(*) FROM SECURITY_EVENTS WHERE action='FLAG'", Long.class));

        stats.put("allowedEvents",
            jdbc.queryForObject("SELECT COUNT(*) FROM SECURITY_EVENTS WHERE action='ALLOW'", Long.class));

        stats.put("activeBlocks",
            jdbc.queryForObject(
                "SELECT COUNT(*) FROM BLOCKED_CLIENTS WHERE active=TRUE AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)",
                Long.class
            ));

        stats.put("threatBreakdown",
            jdbc.queryForList(
                "SELECT threat_type, COUNT(*) AS total FROM SECURITY_EVENTS GROUP BY threat_type"
            ));

        stats.put("recentEvents",
            jdbc.queryForList(
                "SELECT * FROM SECURITY_EVENTS ORDER BY occurred_at DESC LIMIT 10"
            ));

        return stats;
    }

    public List<Map<String, Object>> getEvents(String threat, String action, int limit) {
        StringBuilder sql = new StringBuilder(
            "SELECT * FROM SECURITY_EVENTS WHERE 1=1"
        );

        List<Object> params = new ArrayList<>();

        if (threat != null && !threat.isBlank()) {
            sql.append(" AND threat_type = ?");
            params.add(threat);
        }

        if (action != null && !action.isBlank()) {
            sql.append(" AND action = ?");
            params.add(action);
        }

        sql.append(" ORDER BY occurred_at DESC LIMIT ?");
        params.add(Math.max(1, Math.min(limit, 500)));

        return jdbc.queryForList(sql.toString(), params.toArray());
    }

    public List<Map<String, Object>> getRules() {
        return jdbc.queryForList(
            "SELECT * FROM DETECTION_RULES ORDER BY rule_id"
        );
    }

    @Transactional
    public void updateRule(Long id, int threshold, boolean enabled, String admin) {
        if (threshold < 1 || threshold > 100) {
            throw new IllegalArgumentException(
                "Threshold must be between 1 and 100."
            );
        }

        int updated = jdbc.update(
            "UPDATE DETECTION_RULES SET threshold=?, enabled=? WHERE rule_id=?",
            threshold, enabled, id
        );

        if (updated == 0) {
            throw new IllegalArgumentException("Detection rule not found.");
        }

        audit(admin, "UPDATE_DETECTION_RULE",
            "Rule ID: " + id + ", threshold: " + threshold + ", enabled: " + enabled);
    }

    public List<Map<String, Object>> getBlockedClients() {
        return jdbc.queryForList("""
            SELECT block_id, client_ip, reason, blocked_at, expires_at,
                   active,
                   CASE
                       WHEN active = TRUE
                        AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
                       THEN 'BLOCKED'
                       ELSE 'INACTIVE / EXPIRED'
                   END AS status
            FROM BLOCKED_CLIENTS
            ORDER BY blocked_at DESC
            LIMIT 300
            """);
    }

    @Transactional
    public void unblockClient(Long id, String admin) {
        int updated = jdbc.update(
            "UPDATE BLOCKED_CLIENTS SET active = FALSE WHERE block_id = ? AND active = TRUE",
            id
        );

        if (updated == 0) {
            throw new IllegalArgumentException(
                "Block not found or already inactive."
            );
        }

        String clientIp = jdbc.queryForObject(
            "SELECT client_ip FROM BLOCKED_CLIENTS WHERE block_id = ?",
            String.class,
            id
        );

        jdbc.update(
            "DELETE FROM LOGIN_ATTEMPTS WHERE client_ip = ?",
            clientIp
        );

        audit(admin, "UNBLOCK_CLIENT",
            "Manually deactivated IP block ID: " + id + ", IP: " + clientIp);
    }

    public List<Map<String, Object>> getAuditLogs(int limit) {
        return jdbc.queryForList(
            "SELECT * FROM AUDIT_LOGS ORDER BY occurred_at DESC LIMIT ?",
            Math.max(1, Math.min(limit, 500))
        );
    }

    public void audit(String username, String operation, String details) {
        jdbc.update(
            "INSERT INTO AUDIT_LOGS (admin_username, operation, details) VALUES (?, ?, ?)",
            username, operation, details
        );
    }
}