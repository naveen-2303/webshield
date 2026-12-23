package com.webshield.gateway.detection;

import java.util.List;

public record DetectionReport(
        boolean sqlInjectionDetected,
        boolean xssDetected,
        List<String> sqlIndicators,
        List<String> xssIndicators
) {
    public DetectionReport {
        sqlIndicators = List.copyOf(sqlIndicators);
        xssIndicators = List.copyOf(xssIndicators);
    }

    public boolean isThreatDetected() {
        return sqlInjectionDetected || xssDetected;
    }
}
