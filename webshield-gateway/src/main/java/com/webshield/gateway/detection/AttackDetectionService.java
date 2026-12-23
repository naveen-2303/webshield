package com.webshield.gateway.detection;

import com.webshield.gateway.inspection.InspectedRequest;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class AttackDetectionService {

    private final SqlInjectionDetector sqlInjectionDetector;
    private final XssDetector xssDetector;
    private final DetectionRuleService ruleService;

    public AttackDetectionService(
            SqlInjectionDetector sqlInjectionDetector,
            XssDetector xssDetector,
            DetectionRuleService ruleService) {

        this.sqlInjectionDetector = sqlInjectionDetector;
        this.xssDetector = xssDetector;
        this.ruleService = ruleService;
    }

    public DetectionReport analyze(InspectedRequest request) {

        List<String> sqlIndicators = new ArrayList<>();
        List<String> xssIndicators = new ArrayList<>();

        inspectValue(
            "PATH",
            request.path(),
            sqlIndicators,
            xssIndicators
        );

        request.queryParameters().forEach((key, values) -> {

            inspectValue(
                "PARAMETER_NAME:" + key,
                key,
                sqlIndicators,
                xssIndicators
            );

            values.forEach(value -> inspectValue(
                "PARAMETER_VALUE:" + key,
                value,
                sqlIndicators,
                xssIndicators
            ));
        });

        // Inspect the actual HTTP request body.
        inspectValue(
            "REQUEST_BODY",
            request.body(),
            sqlIndicators,
            xssIndicators
        );

        return new DetectionReport(
            !sqlIndicators.isEmpty(),
            !xssIndicators.isEmpty(),
            List.copyOf(sqlIndicators),
            List.copyOf(xssIndicators)
        );
    }

    private void inspectValue(
            String source,
            String value,
            List<String> sqlIndicators,
            List<String> xssIndicators) {

        if (ruleService.isEnabled("SQL_INJECTION")) {
            sqlInjectionDetector.detect(value).forEach(
                pattern -> sqlIndicators.add(source + " -> " + pattern)
            );
        }

        if (ruleService.isEnabled("CROSS_SITE_SCRIPTING")) {
            xssDetector.detect(value).forEach(
                pattern -> xssIndicators.add(source + " -> " + pattern)
            );
        }
    }
}