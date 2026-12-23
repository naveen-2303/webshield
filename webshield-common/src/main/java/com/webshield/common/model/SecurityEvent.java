package com.webshield.common.model;

import com.webshield.common.enums.RiskLevel;
import com.webshield.common.enums.SecurityAction;
import com.webshield.common.enums.ThreatType;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record SecurityEvent(
        UUID eventId,
        Instant occurredAt,
        String clientIp,
        String httpMethod,
        String requestPath,
        ThreatType threatType,
        RiskLevel riskLevel,
        SecurityAction action,
        int riskScore,
        String description,
        String requestId
) {

    public SecurityEvent {
        eventId = Objects.requireNonNullElseGet(
                eventId, UUID::randomUUID
        );

        occurredAt = Objects.requireNonNullElseGet(
                occurredAt, Instant::now
        );

        Objects.requireNonNull(clientIp);
        Objects.requireNonNull(httpMethod);
        Objects.requireNonNull(requestPath);
        Objects.requireNonNull(threatType);
        Objects.requireNonNull(riskLevel);
        Objects.requireNonNull(action);

        if (riskScore < 0 || riskScore > 100) {
            throw new IllegalArgumentException(
                    "Risk score must be between 0 and 100"
            );
        }

        description = Objects.requireNonNullElse(description, "");
    }
}
