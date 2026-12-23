package com.webshield.admin.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.*;
import java.time.Duration;

public class ApiClient {

    private static final String BASE_URL =
        "http://localhost:8080/api/admin";

    private final CookieManager cookies =
        new CookieManager(null, CookiePolicy.ACCEPT_ALL);

    private final HttpClient client =
        HttpClient.newBuilder()
            .cookieHandler(cookies)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    private final ObjectMapper mapper = new ObjectMapper();

    private JsonNode send(String method, String path, Object body)
            throws Exception {

        HttpRequest.Builder builder = HttpRequest.newBuilder()
            .uri(URI.create(BASE_URL + path))
            .timeout(Duration.ofSeconds(10))
            .header("Accept", "application/json");

        if (body != null) {
            builder.header("Content-Type", "application/json")
                .method(method,
                    HttpRequest.BodyPublishers.ofString(
                        mapper.writeValueAsString(body)));
        } else {
            builder.method(method,
                HttpRequest.BodyPublishers.noBody());
        }

        HttpResponse<String> response = client.send(
            builder.build(),
            HttpResponse.BodyHandlers.ofString()
        );

        JsonNode result = response.body().isBlank()
            ? mapper.createObjectNode()
            : mapper.readTree(response.body());

        if (response.statusCode() < 200 ||
                response.statusCode() >= 300) {

            String message = result.has("error")
                ? result.get("error").asText()
                : "Server returned HTTP " + response.statusCode();

            throw new RuntimeException(message);
        }

        return result;
    }

    public JsonNode login(String username, String password)
            throws Exception {

        return send("POST", "/login",
            java.util.Map.of(
                "username", username,
                "password", password
            ));
    }

    public JsonNode me() throws Exception {
        return send("GET", "/me", null);
    }

    public JsonNode stats() throws Exception {
        return send("GET", "/stats", null);
    }

    public JsonNode events(String threat, String action)
            throws Exception {

        String path = "/events?limit=200";

        if (!threat.equals("ALL")) {
            path += "&threat=" +
                java.net.URLEncoder.encode(
                    threat, java.nio.charset.StandardCharsets.UTF_8);
        }

        if (!action.equals("ALL")) {
            path += "&action=" +
                java.net.URLEncoder.encode(
                    action, java.nio.charset.StandardCharsets.UTF_8);
        }

        return send("GET", path, null);
    }

    public JsonNode rules() throws Exception {
        return send("GET", "/rules", null);
    }

    public JsonNode updateRule(long id, int threshold, boolean enabled)
            throws Exception {

        return send("PUT", "/rules/" + id,
            java.util.Map.of(
                "threshold", threshold,
                "enabled", enabled
            ));
    }

    public JsonNode blocks() throws Exception {
        return send("GET", "/blocks", null);
    }

    public JsonNode unblock(long id) throws Exception {
        return send("POST", "/blocks/" + id + "/unblock", null);
    }

    public JsonNode auditLogs() throws Exception {
        return send("GET", "/audit-logs?limit=200", null);
    }

    public void logout() throws Exception {
        send("POST", "/logout", null);
        cookies.getCookieStore().removeAll();
    }
}