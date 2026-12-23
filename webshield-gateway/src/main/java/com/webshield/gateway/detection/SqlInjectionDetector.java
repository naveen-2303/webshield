package com.webshield.gateway.detection;

import java.util.List;
import java.util.Locale;

import org.springframework.stereotype.Component;

@Component
public class SqlInjectionDetector {

    private static final List<String> PATTERNS = List.of(
            "' OR '1'='1",
            "' OR 1=1",
            "\" OR \"1\"=\"1",
            "UNION SELECT",
            "UNION ALL SELECT",
            "SLEEP(",
            "BENCHMARK(",
            "DROP TABLE",
            "INSERT INTO",
            "DELETE FROM",
            "UPDATE ",
            "--",
            "/*",
            "*/",
            "XP_CMDSHELL"
    );

    public List<String> detect(String input) {

        if (input == null || input.isBlank()) {
            return List.of();
        }

        String normalized = input.toUpperCase(Locale.ROOT);

        return PATTERNS.stream()
                .filter(normalized::contains)
                .toList();
    }
}
