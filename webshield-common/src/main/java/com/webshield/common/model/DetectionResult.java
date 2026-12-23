package com.webshield.common.model;

import com.webshield.common.enums.RiskLevel;
import com.webshield.common.enums.SecurityAction;
import com.webshield.common.enums.ThreatType;

import java.util.List;
import java.util.Objects;

public record DetectionResult(
        boolean detected,
        ThreatType threatType,
        RiskLevel riskLevel,
        SecurityAction action,
        int riskScore,
        String reason,
        List<String> matchedIndicators
) {

    public DetectionResult {
        Objects.requireNonNull(threatType);
        Objects.requireNonNull(riskLevel);
        Objects.requireNonNull(action);

        if (riskScore < 0 || riskScore > 100) {
            throw new IllegalArgumentException(
                    "Risk score must be between 0 and 100"
            );
        }

        reason = Objects.requireNonNullElse(reason, "");
        matchedIndicators = matchedIndicators == null
                ? List.of()
                : List.copyOf(matchedIndicators);
    }
}
