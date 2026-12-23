package com.webshield.gateway.detection;

import com.webshield.common.enums.RiskLevel;
import java.util.List;

public record RiskAssessment(
        int riskScore,
        RiskLevel riskLevel,
        List<String> reasons
) {
    public RiskAssessment {
        if (riskScore < 0 || riskScore > 100) {
            throw new IllegalArgumentException("Risk score must be between 0 and 100");
        }

        reasons = reasons == null ? List.of() : List.copyOf(reasons);
    }
}
