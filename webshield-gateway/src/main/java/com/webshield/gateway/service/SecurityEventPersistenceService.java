package com.webshield.gateway.service;

import com.webshield.common.enums.SecurityAction;
import com.webshield.common.enums.RiskLevel;
import com.webshield.gateway.detection.DetectionReport;
import com.webshield.gateway.detection.RiskAssessment;
import com.webshield.gateway.inspection.InspectedRequest;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
public class SecurityEventPersistenceService {

    private final JdbcTemplate jdbcTemplate;

    public SecurityEventPersistenceService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void save(
            InspectedRequest request,
            DetectionReport report,
            RiskAssessment assessment,
            SecurityAction action) {

        if (!report.isThreatDetected()) {
            return;
        }

        String threatType;

        if (report.sqlInjectionDetected() && report.xssDetected()) {
            threatType = "MULTIPLE_THREATS";
        } else if (report.sqlInjectionDetected()) {
            threatType = "SQL_INJECTION";
        } else {
            threatType = "CROSS_SITE_SCRIPTING";
        }

        insertEvent(
            request,
            threatType,
            assessment.riskLevel().name(),
            assessment.riskScore(),
            action.name(),
            String.join("; ", assessment.reasons())
        );
    }

    public void saveBruteForce(InspectedRequest request, int attempts) {
        insertEvent(
            request,
            "BRUTE_FORCE",
            RiskLevel.CRITICAL.name(),
            85,
            SecurityAction.BLOCK.name(),
            "Repeated authentication failures. Attempts: " + attempts
        );
    }

    private void insertEvent(
            InspectedRequest request,
            String threatType,
            String riskLevel,
            int score,
            String action,
            String description) {

        jdbcTemplate.update("""
            INSERT INTO SECURITY_EVENTS
            (event_id, request_id, client_ip, http_method,
             request_path, threat_type, risk_level, risk_score,
             action, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            UUID.randomUUID().toString(),
            request.requestId(),
            request.clientIp(),
            request.method(),
            request.path(),
            threatType,
            riskLevel,
            score,
            action,
            description
        );
    }
}