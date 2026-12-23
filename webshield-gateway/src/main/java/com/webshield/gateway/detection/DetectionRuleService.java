package com.webshield.gateway.detection;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.HashMap;

@Service
public class DetectionRuleService {

    private static final Logger logger =
        LoggerFactory.getLogger(DetectionRuleService.class);

    private final JdbcTemplate jdbc;

    private volatile Map<String, DetectionRule> rules = Map.of(
        "SQL_INJECTION", new DetectionRule(65, true),
        "CROSS_SITE_SCRIPTING", new DetectionRule(65, true)
    );

    public DetectionRuleService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostConstruct
    public void initialize() {
        refreshRules();
    }

    @Scheduled(fixedDelay = 5000)
    public void refreshRules() {
        try {
            Map<String, DetectionRule> updated = new HashMap<>();

            jdbc.query(
                "SELECT threat_type, threshold, enabled FROM DETECTION_RULES",
                rs -> {
                    updated.put(
                        rs.getString("threat_type"),
                        new DetectionRule(
                            rs.getInt("threshold"),
                            rs.getBoolean("enabled")
                        )
                    );
                }
            );

            if (!updated.isEmpty()) {
                rules = Map.copyOf(updated);
                logger.debug("Detection rules refreshed: {}", rules);
            }

        } catch (Exception ex) {
            logger.error(
                "Could not refresh detection rules. Keeping previous configuration.",
                ex
            );
        }
    }

    public boolean isEnabled(String threatType) {
        DetectionRule rule = rules.get(threatType);
        return rule == null || rule.enabled();
    }

    public int getThreshold(String threatType) {
        DetectionRule rule = rules.get(threatType);
        return rule == null ? 65 : rule.threshold();
    }

    public int getBlockingThreshold(DetectionReport report) {

        int threshold = 101;

        if (report.sqlInjectionDetected()) {
            threshold = Math.min(
                threshold,
                getThreshold("SQL_INJECTION")
            );
        }

        if (report.xssDetected()) {
            threshold = Math.min(
                threshold,
                getThreshold("CROSS_SITE_SCRIPTING")
            );
        }

        return threshold;
    }

    private record DetectionRule(int threshold, boolean enabled) {}
}
