package com.webshield.gateway.inspection;

import java.util.List;
import java.util.Map;
import java.util.Objects;

public record InspectedRequest(
        String method,
        String path,
        Map<String, List<String>> queryParameters,
        String clientIp,
        String userAgent,
        String contentType,
        long contentLength,
        String body,
        String requestId
) {
    public InspectedRequest {
        Objects.requireNonNull(method);
        Objects.requireNonNull(path);
        Objects.requireNonNull(clientIp);
        Objects.requireNonNull(requestId);

        body = body == null ? "" : body;

        queryParameters = queryParameters == null
                ? Map.of()
                : queryParameters.entrySet().stream().collect(
                        java.util.stream.Collectors.toUnmodifiableMap(
                                Map.Entry::getKey,
                                entry -> List.copyOf(entry.getValue())
                        )
                );
    }
}