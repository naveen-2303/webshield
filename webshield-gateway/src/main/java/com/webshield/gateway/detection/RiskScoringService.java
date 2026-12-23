package com.webshield.gateway.detection;

import com.webshield.common.enums.RiskLevel;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class RiskScoringService {

    public RiskAssessment calculate(DetectionReport report) {

        int score = 0;
        List<String> reasons = new ArrayList<>();

        if (report.sqlInjectionDetected()) {
            score += 70;
            reasons.add("SQL injection indicators detected");
        }

        if (report.xssDetected()) {
            score += 65;
            reasons.add("XSS indicators detected");
        }

        // Combined detection receives a defined critical score.
        if (report.sqlInjectionDetected() && report.xssDetected()) {
            score = 90;
            reasons.add("Multiple attack categories detected");
        }

        RiskLevel level;

        if (score >= 75) {
            level = RiskLevel.CRITICAL;
        } else if (score >= 50) {
            level = RiskLevel.HIGH;
        } else if (score >= 25) {
            level = RiskLevel.MEDIUM;
        } else {
            level = RiskLevel.LOW;
        }

        return new RiskAssessment(score, level, reasons);
    }
}
