package com.webshield.gateway.detection;

import com.webshield.gateway.inspection.InspectedRequest;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static com.webshield.common.enums.SecurityAction.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

class GatewayDecisionTest {
    private final DetectionRuleService rules = new DetectionRuleService(null);
    private final DecisionService decision = new DecisionService(rules);
    private final RiskScoringService scoring = new RiskScoringService();

    private DetectionReport inspect(String note) {
        var request = new InspectedRequest("GET", "/api/public", Map.of("note", List.of(note)),
                "127.0.0.1", "lab", null, 0, "", "test");
        return new AttackDetectionService(new SqlInjectionDetector(), new XssDetector(), rules)
                .analyze(request);
    }

    @Test void ordinaryRequestPasses() {
        var report = inspect("training");
        assertEquals(ALLOW, decision.decide(scoring.calculate(report), report));
    }

    @Test void inertMarkerHitsDefaultBoundary() {
        var report = inspect("training-Alert(");
        var risk = scoring.calculate(report);
        assertEquals(65, risk.riskScore());
        assertEquals(BLOCK, decision.decide(risk, report));
    }

    @Test void highScoreAloneOnlyFlags() {
        assertEquals(FLAG, decision.decide(scoring.calculate(inspect("Alert(")), inspect("training")));
    }

    @Test void combinedIndicatorsUseCriticalScore() {
        var report = new DetectionReport(true, true, List.of(), List.of());
        assertEquals(90, scoring.calculate(report).riskScore());
        assertEquals(BLOCK, decision.decide(scoring.calculate(report), report));
    }
}
