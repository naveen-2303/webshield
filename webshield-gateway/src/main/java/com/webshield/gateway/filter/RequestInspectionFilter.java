package com.webshield.gateway.filter;

import com.webshield.common.enums.SecurityAction;
import com.webshield.gateway.detection.*;
import com.webshield.gateway.inspection.*;
import com.webshield.gateway.service.*;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

@Component
public class RequestInspectionFilter implements GlobalFilter, Ordered {

    private static final Logger logger =
        LoggerFactory.getLogger(RequestInspectionFilter.class);

    private static final int MAX_INSPECTED_BODY_BYTES = 64 * 1024;

    private final HttpRequestInspector inspector;
    private final AttackDetectionService detectionService;
    private final RiskScoringService riskScoringService;
    private final DecisionService decisionService;
    private final SecurityEventPersistenceService eventPersistenceService;
    private final ClientProtectionService clientProtectionService;

    public RequestInspectionFilter(
            HttpRequestInspector inspector,
            AttackDetectionService detectionService,
            RiskScoringService riskScoringService,
            DecisionService decisionService,
            SecurityEventPersistenceService eventPersistenceService,
            ClientProtectionService clientProtectionService) {

        this.inspector = inspector;
        this.detectionService = detectionService;
        this.riskScoringService = riskScoringService;
        this.decisionService = decisionService;
        this.eventPersistenceService = eventPersistenceService;
        this.clientProtectionService = clientProtectionService;
    }

    @Override
    public Mono<Void> filter(
            ServerWebExchange exchange,
            GatewayFilterChain chain) {

        return prepareExchange(exchange)
            .flatMap(prepared -> inspectAndForward(
                prepared.exchange(),
                prepared.body(),
                chain
            ))
            .onErrorResume(DataBufferLimitException.class, error -> {

                logger.warn(
                    "REQUEST BODY TOO LARGE | MAX_BYTES={}",
                    MAX_INSPECTED_BODY_BYTES
                );

                return respond(
                    exchange,
                    HttpStatus.PAYLOAD_TOO_LARGE,
                    """
                    {
                        "status": 413,
                        "message": "Request body exceeds WebShield inspection limit"
                    }
                    """
                );
            });
    }

    /*
     * Read supported request bodies once and create a decorated request.
     * The decorated request replays the exact original bytes downstream.
     */
    private Mono<PreparedExchange> prepareExchange(
            ServerWebExchange exchange) {

        ServerHttpRequest request = exchange.getRequest();
        MediaType contentType = request.getHeaders().getContentType();

        if (!isInspectableBody(contentType)
                || request.getHeaders().getContentLength() == 0) {

            return Mono.just(
                new PreparedExchange(exchange, "")
            );
        }

        return DataBufferUtils.join(
                request.getBody(),
                MAX_INSPECTED_BODY_BYTES
            )
            .map(buffer -> {

                byte[] bytes = new byte[buffer.readableByteCount()];

                try {
                    buffer.read(bytes);
                } finally {
                    DataBufferUtils.release(buffer);
                }

                return bytes;
            })
            .defaultIfEmpty(new byte[0])
            .map(bytes -> {

                ServerHttpRequest decoratedRequest =
                    new ServerHttpRequestDecorator(request) {

                        @Override
                        public HttpHeaders getHeaders() {

                            HttpHeaders headers = new HttpHeaders();
                            headers.putAll(super.getHeaders());

                            headers.remove(HttpHeaders.TRANSFER_ENCODING);
                            headers.setContentLength(bytes.length);

                            return headers;
                        }

                        @Override
                        public Flux<DataBuffer> getBody() {

                            return Flux.defer(() ->
                                Flux.just(
                                    exchange.getResponse()
                                        .bufferFactory()
                                        .wrap(bytes)
                                )
                            );
                        }
                    };

                ServerWebExchange decoratedExchange =
                    exchange.mutate()
                        .request(decoratedRequest)
                        .build();

                return new PreparedExchange(
                    decoratedExchange,
                    decodeBody(bytes, contentType)
                );
            });
    }

    private boolean isInspectableBody(MediaType contentType) {

        if (contentType == null) {
            return false;
        }

        String type = contentType.getType();
        String subtype = contentType.getSubtype();

        return (
                "application".equalsIgnoreCase(type)
                && (
                    "json".equalsIgnoreCase(subtype)
                    || subtype.toLowerCase().endsWith("+json")
                    || "x-www-form-urlencoded".equalsIgnoreCase(subtype)
                    || "xml".equalsIgnoreCase(subtype)
                    || subtype.toLowerCase().endsWith("+xml")
                )
            )
            || (
                "text".equalsIgnoreCase(type)
                && (
                    "plain".equalsIgnoreCase(subtype)
                    || "xml".equalsIgnoreCase(subtype)
                    || "html".equalsIgnoreCase(subtype)
                )
            );
    }

    private String decodeBody(byte[] bytes, MediaType contentType) {

        String body = new String(bytes, StandardCharsets.UTF_8);
        if (MediaType.APPLICATION_FORM_URLENCODED
                .isCompatibleWith(contentType)) {

            try {
                return URLDecoder.decode(
                    body,
                    StandardCharsets.UTF_8
                );
            } catch (IllegalArgumentException error) {
                logger.debug("Could not decode form body for inspection");
            }
        }

        return body;
    }

    private Mono<Void> inspectAndForward(
            ServerWebExchange exchange,
            String body,
            GatewayFilterChain chain) {

        InspectedRequest inspected = inspector.inspect(exchange, body);

        boolean adminRequest =
            inspected.path().startsWith("/api/admin/");

        // Perform database-backed IP checks away from the event loop.
        return Mono.fromCallable(() ->
                !adminRequest
                    && clientProtectionService.isBlocked(
                        inspected.clientIp()
                    )
            )
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap(blocked -> {

                if (blocked) {

                    logger.warn(
                        "BLOCKED CLIENT | IP={} | PATH={}",
                        inspected.clientIp(),
                        inspected.path()
                    );

                    return respond(
                        exchange,
                        HttpStatus.FORBIDDEN,
                        """
                        {
                            "status": 403,
                            "message": "Client temporarily blocked by WebShield",
                            "requestId": "%s"
                        }
                        """.formatted(inspected.requestId())
                    );
                }

                DetectionReport report =
                    detectionService.analyze(inspected);

                RiskAssessment assessment =
                    riskScoringService.calculate(report);

                SecurityAction action =
                    decisionService.decide(assessment, report);

                logger.info(
                    "REQUEST | ID={} | IP={} | METHOD={} | PATH={} | SCORE={} | LEVEL={} | ACTION={}",
                    inspected.requestId(),
                    inspected.clientIp(),
                    inspected.method(),
                    inspected.path(),
                    assessment.riskScore(),
                    assessment.riskLevel(),
                    action
                );

                Mono<Void> saveEvent = Mono.<Void>fromRunnable(() ->
                    eventPersistenceService.save(
                        inspected,
                        report,
                        assessment,
                        action
                    )
                ).subscribeOn(Schedulers.boundedElastic());

                return saveEvent.then(Mono.<Void>defer(() -> {

                    if (action == SecurityAction.BLOCK) {

                        logger.warn(
                            "REQUEST BLOCKED | ID={} | REASONS={}",
                            inspected.requestId(),
                            assessment.reasons()
                        );

                        return respond(
                            exchange,
                            HttpStatus.FORBIDDEN,
                            """
                            {
                                "status": 403,
                                "message": "Request blocked by WebShield",
                                "requestId": "%s",
                                "riskScore": %d,
                                "riskLevel": "%s",
                                "action": "%s"
                            }
                            """.formatted(
                                inspected.requestId(),
                                assessment.riskScore(),
                                assessment.riskLevel(),
                                action
                            )
                        );
                    }

                    if (action == SecurityAction.FLAG) {
                        logger.warn(
                            "REQUEST FLAGGED | ID={}",
                            inspected.requestId()
                        );
                    }

                    ServerHttpRequest updatedRequest =
                        exchange.getRequest()
                            .mutate()
                            .header(
                                "X-WebShield-Request-ID",
                                inspected.requestId()
                            )
                            .build();

                    ServerWebExchange updatedExchange =
                        exchange.mutate()
                            .request(updatedRequest)
                            .build();

                    Mono<Void> forwarded = chain.filter(updatedExchange);

                    // Observe the protected application's login result.
                    if ("POST".equalsIgnoreCase(inspected.method())
                            && "/api/auth/login".equals(inspected.path())) {

                        return forwarded.then(
                            Mono.<Void>fromRunnable(() -> {

                                var status =
                                    exchange.getResponse().getStatusCode();

                                if (status != null && status.value() == 401) {

                                    int attempts =
                                        clientProtectionService
                                            .recordFailedLogin(
                                                inspected.clientIp()
                                            );

                                    logger.warn(
                                        "FAILED LOGIN | IP={} | ATTEMPTS={}",
                                        inspected.clientIp(),
                                        attempts
                                    );

                                    if (attempts == 5) {

                                        eventPersistenceService
                                            .saveBruteForce(
                                                inspected,
                                                attempts
                                            );

                                        logger.error(
                                            "AUTOMATIC IP BLOCK ACTIVATED | IP={}",
                                            inspected.clientIp()
                                        );
                                    }

                                } else if (status != null
                                        && status.is2xxSuccessful()) {

                                    clientProtectionService
                                        .clearLoginAttempts(
                                            inspected.clientIp()
                                        );
                                }

                            }).subscribeOn(Schedulers.boundedElastic())
                        );
                    }

                    return forwarded;

                })).onErrorResume(error -> {

                    logger.error(
                        "WEBSHIELD REQUEST PROCESSING FAILED | ID={}",
                        inspected.requestId(),
                        error
                    );

                    if (!exchange.getResponse().isCommitted()) {

                        return respond(
                            exchange,
                            HttpStatus.INTERNAL_SERVER_ERROR,
                            """
                            {
                                "status": 500,
                                "message": "WebShield request processing failed"
                            }
                            """
                        );
                    }

                    return Mono.error(error);
                });
            });
    }

    private Mono<Void> respond(
            ServerWebExchange exchange,
            HttpStatus status,
            String body) {

        if (exchange.getResponse().isCommitted()) {
            return Mono.error(
                new IllegalStateException("Response already committed")
            );
        }

        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders()
            .setContentType(MediaType.APPLICATION_JSON);

        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);

        return exchange.getResponse().writeWith(
            Mono.just(
                exchange.getResponse()
                    .bufferFactory()
                    .wrap(bytes)
            )
        );
    }

    private record PreparedExchange(
            ServerWebExchange exchange,
            String body) {
    }

    @Override
    public int getOrder() {
        return -100;
    }
}