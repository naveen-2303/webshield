package com.webshield.gateway.detection;

import java.util.List;
import java.util.Locale;

import org.springframework.stereotype.Component;

@Component
public class XssDetector {

    private static final List<String> PATTERNS = List.of(
            "<SCRIPT",
            "</SCRIPT>",
            "JAVASCRIPT:",
            "ONERROR=",
            "ONLOAD=",
            "ONCLICK=",
            "ONMOUSEOVER=",
            "<IFRAME",
            "<SVG",
            "ALERT(",
            "DOCUMENT.COOKIE",
            "DOCUMENT.WRITE",
            "EVAL("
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
