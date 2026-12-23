package com.webshield.gateway.inspection;

import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import java.net.InetSocketAddress;
import java.util.UUID;

@Component
public class HttpRequestInspector {

    public InspectedRequest inspect(ServerWebExchange exchange) {
        return inspect(exchange, "");
    }

    public InspectedRequest inspect(
            ServerWebExchange exchange,
            String body) {

        ServerHttpRequest request = exchange.getRequest();

        String clientIp = "UNKNOWN";

        InetSocketAddress remoteAddress = request.getRemoteAddress();

        if (remoteAddress != null) {
            if (remoteAddress.getAddress() != null) {
                clientIp = remoteAddress.getAddress().getHostAddress();
            } else {
                clientIp = remoteAddress.getHostString();
            }
        }

        return new InspectedRequest(
                request.getMethod() != null
                        ? request.getMethod().name()
                        : "UNKNOWN",
                request.getURI().getPath(),
                request.getQueryParams(),
                clientIp,
                request.getHeaders().getFirst("User-Agent"),
                request.getHeaders().getFirst("Content-Type"),
                request.getHeaders().getContentLength(),
                body,
                UUID.randomUUID().toString()
        );
    }
}