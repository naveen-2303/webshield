package com.webshield.gateway.detection;

import com.webshield.common.enums.SecurityAction;
import org.springframework.stereotype.Service;

@Service
public class DecisionService {

    private final DetectionRuleService ruleService;

    public DecisionService(DetectionRuleService ruleService) {
        this.ruleService = ruleService;
    }

    public SecurityAction decide(
            RiskAssessment assessment,
            DetectionReport report) {

        int score = assessment.riskScore();

        if (report.isThreatDetected()
                && score >= ruleService.getBlockingThreshold(report)) {
            return SecurityAction.BLOCK;
        }

        if (score >= 25) {
            return SecurityAction.FLAG;
        }

        return SecurityAction.ALLOW;
    }
}
