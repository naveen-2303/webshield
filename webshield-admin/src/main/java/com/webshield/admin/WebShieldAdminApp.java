package com.webshield.admin;

import com.webshield.admin.api.ApiClient;
import com.fasterxml.jackson.databind.JsonNode;

import javafx.animation.*;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.geometry.*;
import javafx.scene.*;
import javafx.scene.control.*;
import javafx.scene.effect.GaussianBlur;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.stage.Stage;
import javafx.util.Duration;

import java.util.*;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public class WebShieldAdminApp extends Application {

    private final ApiClient api = new ApiClient();
    private final AtomicBoolean apiBusy = new AtomicBoolean(false);

    private Stage stage;
    private String username;
    private String currentView = "overview";

    private BorderPane shell;
    private StackPane contentHost;

    private Label headerTitle;
    private Label headerSubtitle;
    private Label statusLabel;
    private Circle statusDot;

    private Timeline autoRefresh;
    private Timeline pulseAnimation;

    private final Map<String, Node> views = new HashMap<>();
    private final Map<String, Button> navigation = new HashMap<>();

    private Label totalValue;
    private Label blockedValue;
    private Label flaggedValue;
    private Label activeValue;

    private TableView<Map<String, String>> recentTable;
    private TableView<Map<String, String>> eventsTable;
    private TableView<Map<String, String>> rulesTable;
    private TableView<Map<String, String>> auditTable;
    private TableView<Map<String, String>> blocksTable;

    private ComboBox<String> eventThreatFilter;
    private ComboBox<String> eventActionFilter;

    private TextField ruleThreshold;
    private CheckBox ruleEnabled;
    private Label ruleStatus;

    private VBox threatChart;

    @Override
    public void start(Stage primaryStage) {

        stage = primaryStage;
        stage.setTitle("WebShield | Security Operations Center");
        stage.setMinWidth(1120);
        stage.setMinHeight(740);

        showLogin();

        stage.show();
    }

    // ========================================================
    // COMMON UI COMPONENTS
    // ========================================================

    private Label label(String text, String style) {
        Label result = new Label(text);
        result.getStyleClass().add(style);
        return result;
    }

    private Button button(String text, String style) {
        Button result = new Button(text);
        result.getStyleClass().add(style);
        result.setCursor(javafx.scene.Cursor.HAND);
        return result;
    }

    private ScrollPane scrollPage(VBox content) {

        ScrollPane scroll = new ScrollPane(content);

        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);

        scroll.getStyleClass().add("content-scroll");

        return scroll;
    }

    private VBox page() {

        VBox box = new VBox(22);
        box.setPadding(new Insets(30));
        box.getStyleClass().add("page-content");

        return box;
    }

    private VBox sectionHeader(String title, String description) {

        VBox header = new VBox(6);

        header.getChildren().addAll(
            label(title, "page-title"),
            label(description, "page-description")
        );

        return header;
    }

    private VBox surface(String title, Node... contents) {

        VBox box = new VBox(15);
        box.getStyleClass().add("surface-card");
        box.setPadding(new Insets(20));

        box.getChildren().add(label(title, "section-title"));
        box.getChildren().addAll(contents);

        return box;
    }

    private void setStatus(String text) {
        if (statusLabel != null) {
            statusLabel.setText(text);
        }
    }

    private String errorMessage(Exception ex) {

        if (ex.getMessage() == null || ex.getMessage().isBlank()) {
            return "An unexpected error occurred.";
        }

        return ex.getMessage();
    }

    // ========================================================
    // ASYNCHRONOUS API OPERATIONS
    // ========================================================

    private <T> void execute(
            String description,
            Callable<T> operation,
            Consumer<T> success) {

        execute(description, operation, success, null);
    }

    private <T> void execute(
            String description,
            Callable<T> operation,
            Consumer<T> success,
            Consumer<Exception> failure) {

        if (!apiBusy.compareAndSet(false, true)) {
            return;
        }

        setStatus(description + "...");

        Thread worker = new Thread(() -> {

            try {

                T result = operation.call();

                Platform.runLater(() -> {

                    apiBusy.set(false);

                    if (success != null) {
                        success.accept(result);
                    }

                    setStatus(description + " completed.");
                });

            } catch (Exception ex) {

                Platform.runLater(() -> {

                    apiBusy.set(false);

                    setStatus("ERROR: " + errorMessage(ex));

                    if (failure != null) {
                        failure.accept(ex);
                    }
                });
            }

        }, "webshield-api-worker");

        worker.setDaemon(true);
        worker.start();
    }

    // ========================================================
    // LOGIN SCREEN
    // ========================================================

    private void showLogin() {

        stopAnimations();

        HBox layout = new HBox();
        layout.getStyleClass().add("login-layout");

        VBox hero = new VBox(24);
        hero.getStyleClass().add("login-hero");
        hero.setPadding(new Insets(55));
        hero.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(hero, Priority.ALWAYS);

        Label logo = label("⬡  WEBSHIELD", "hero-logo");

        Label heroTitle = label(
            "Your application.\nYour security.\nYour control.",
            "hero-title"
        );

        Label heroDescription = label(
            "Intelligent request inspection, threat detection " +
            "and centralized security monitoring.",
            "hero-description"
        );

        Label heroFooter = label(
            "WEB APPLICATION SECURITY GATEWAY",
            "hero-footer"
        );

        hero.getChildren().addAll(
            logo,
            heroTitle,
            heroDescription,
            new Region(),
            heroFooter
        );

        VBox form = new VBox(17);
        form.getStyleClass().add("login-form");
        form.setAlignment(Pos.CENTER_LEFT);
        form.setPadding(new Insets(45));
        form.setMaxWidth(460);

        Label heading = label("Welcome back", "login-title");

        Label subtitle = label(
            "Sign in to your security control center.",
            "page-description"
        );

        TextField user = new TextField();
        user.setPromptText("Administrator username");
        user.getStyleClass().add("form-input");

        PasswordField password = new PasswordField();
        password.setPromptText("Administrator password");
        password.getStyleClass().add("form-input");

        Button login = button("Secure Login  →", "primary-button");
        login.setMaxWidth(Double.MAX_VALUE);
        login.setDefaultButton(true);

        Label feedback = label("", "form-feedback");

        Runnable authenticate = () -> {

            if (login.isDisabled()) return;

            if (user.getText().isBlank()) {
                feedback.setText("Enter administrator username.");
                user.requestFocus();
                return;
            }

            if (password.getText().isBlank()) {
                feedback.setText("Enter administrator password.");
                password.requestFocus();
                return;
            }

            login.setDisable(true);
            feedback.setText("Authenticating securely...");

            Thread worker = new Thread(() -> {

                try {

                    api.login(user.getText(), password.getText());

                    username = user.getText();

                    Platform.runLater(this::showDashboard);

                } catch (Exception ex) {

                    Platform.runLater(() -> {

                        feedback.setText(errorMessage(ex));
                        login.setDisable(false);
                        password.requestFocus();

                    });
                }

            }, "webshield-login");

            worker.setDaemon(true);
            worker.start();
        };

        user.setOnAction(e -> password.requestFocus());
        password.setOnAction(e -> authenticate.run());
        login.setOnAction(e -> authenticate.run());

        form.getChildren().addAll(
            label("ADMINISTRATOR ACCESS", "eyebrow"),
            heading,
            subtitle,
            new Region(),
            label("USERNAME", "field-label"),
            user,
            label("PASSWORD", "field-label"),
            password,
            login,
            feedback,
            label("Protected administrative environment", "muted-small")
        );

        layout.getChildren().addAll(hero, form);

        StackPane root = new StackPane(layout);
        root.getStyleClass().add("login-root");

        Scene scene = new Scene(root, 1280, 820);
        applyStyles(scene);

        stage.setScene(scene);
        stage.centerOnScreen();
    }

    // ========================================================
    // DASHBOARD SHELL
    // ========================================================

    private void showDashboard() {

        views.clear();
        navigation.clear();

        shell = new BorderPane();
        shell.getStyleClass().add("app-root");

        contentHost = new StackPane();
        contentHost.getStyleClass().add("content-host");

        shell.setLeft(createSidebar());
        shell.setTop(createTopbar());
        shell.setCenter(contentHost);

        views.put("overview", createOverview());
        views.put("events", createEvents());
        views.put("rules", createRules());
        views.put("audit", createAudit());
        views.put("blocks", createBlocks());

        Scene scene = new Scene(shell, 1440, 900);
        applyStyles(scene);

        stage.setScene(scene);
        stage.centerOnScreen();

        switchView("overview");

        autoRefresh = new Timeline(
            new KeyFrame(
                Duration.seconds(15),
                event -> refreshCurrentView()
            )
        );

        autoRefresh.setCycleCount(
            Timeline.INDEFINITE
        );

        autoRefresh.play();

        pulseAnimation = new Timeline(
            new KeyFrame(
                Duration.ZERO,
                new KeyValue(statusDot.scaleXProperty(), 0.90),
                new KeyValue(statusDot.scaleYProperty(), 0.90),
                new KeyValue(statusDot.opacityProperty(), 0.65)
            ),
            new KeyFrame(
                Duration.seconds(1.1),
                new KeyValue(statusDot.scaleXProperty(), 1.15),
                new KeyValue(statusDot.scaleYProperty(), 1.15),
                new KeyValue(statusDot.opacityProperty(), 1.0)
            )
        );

        pulseAnimation.setAutoReverse(true);
        pulseAnimation.setCycleCount(Timeline.INDEFINITE);
        pulseAnimation.play();
    }

    private void applyStyles(Scene scene) {

        var stylesheet = getClass().getResource("/styles.css");

        if (stylesheet != null) {
            scene.getStylesheets().add(stylesheet.toExternalForm());
        }
    }

    private void stopAnimations() {

        if (autoRefresh != null) {
            autoRefresh.stop();
        }

        if (pulseAnimation != null) {
            pulseAnimation.stop();
        }
    }

    // ========================================================
    // SIDEBAR
    // ========================================================

    private VBox createSidebar() {

        VBox sidebar = new VBox(20);
        sidebar.getStyleClass().add("sidebar");
        sidebar.setPrefWidth(245);
        sidebar.setMinWidth(245);
        sidebar.setPadding(new Insets(25, 16, 20, 16));

        HBox brand = new HBox(11);
        brand.setAlignment(Pos.CENTER_LEFT);

        Label icon = label("⬡", "brand-symbol");
        Label name = label("WEBSHIELD", "brand-name");

        brand.getChildren().addAll(icon, name);

        Label caption = label(
            "SECURITY OPERATIONS",
            "sidebar-caption"
        );

        VBox menu = new VBox(7);

        menu.getChildren().addAll(
            navigationButton("overview", "◈", "Overview"),
            navigationButton("events", "◉", "Security Events"),
            navigationButton("rules", "⚙", "Detection Rules"),
            navigationButton("audit", "▤", "Audit Logs"),
            navigationButton("blocks", "⊘", "IP Blocks")
        );

        Region spacer = new Region();
        VBox.setVgrow(spacer, Priority.ALWAYS);

        VBox protectedBox = new VBox(7);
        protectedBox.getStyleClass().add("environment-card");

        protectedBox.getChildren().addAll(
            label("◆  PROTECTED", "environment-title"),
            label("Monitoring gateway activity", "environment-text")
        );

        Button logout = button("↪   Sign Out", "logout-button");
        logout.setMaxWidth(Double.MAX_VALUE);

        logout.setOnAction(event -> logout());

        sidebar.getChildren().addAll(
            brand,
            new Region(),
            caption,
            menu,
            spacer,
            protectedBox,
            logout
        );

        return sidebar;
    }

    private Button navigationButton(
            String id,
            String symbol,
            String text) {

        Label icon = label(symbol, "nav-icon");
        Label caption = label(text, "nav-text");

        HBox graphic = new HBox(13, icon, caption);
        graphic.setAlignment(Pos.CENTER_LEFT);

        Button button = new Button();
        button.setGraphic(graphic);
        button.setMaxWidth(Double.MAX_VALUE);
        button.getStyleClass().add("nav-button");

        button.setOnAction(event -> switchView(id));

        navigation.put(id, button);

        return button;
    }

    // ========================================================
    // TOPBAR
    // ========================================================

    private HBox createTopbar() {

        HBox topbar = new HBox(16);
        topbar.setAlignment(Pos.CENTER_LEFT);
        topbar.setPadding(new Insets(17, 28, 17, 28));
        topbar.getStyleClass().add("topbar");

        VBox titleBox = new VBox(4);

        headerTitle = label(
            "Security Overview",
            "topbar-title"
        );

        headerSubtitle = label(
            "Live application security monitoring",
            "topbar-subtitle"
        );

        titleBox.getChildren().addAll(
            headerTitle,
            headerSubtitle
        );

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox systemStatus = new HBox(9);
        systemStatus.setAlignment(Pos.CENTER);

        statusDot = new Circle(5, Color.web("#22c55e"));

        statusLabel = label(
            "SYSTEM ONLINE",
            "status-text"
        );

        systemStatus.getStyleClass().add("status-pill");

        systemStatus.getChildren().addAll(
            statusDot,
            statusLabel
        );

        Button refresh = button(
            "↻  Refresh",
            "secondary-button"
        );

        refresh.setOnAction(event -> refreshCurrentView());

        Label initial = label(
            username == null ? "ADMIN" : username.toUpperCase(),
            "user-badge"
        );

        topbar.getChildren().addAll(
            titleBox,
            spacer,
            systemStatus,
            refresh,
            initial
        );

        return topbar;
    }

    // ========================================================
    // NAVIGATION
    // ========================================================

    private void switchView(String id) {

        Node selected = views.get(id);

        if (selected == null) return;

        currentView = id;

        for (var entry : navigation.entrySet()) {

            Button button = entry.getValue();

            button.getStyleClass().remove("nav-button-active");

            if (entry.getKey().equals(id)) {
                button.getStyleClass().add("nav-button-active");
            }
        }

        String title;
        String subtitle;

        switch (id) {

            case "events" -> {
                title = "Security Events";
                subtitle = "Inspect and filter recorded security threats";
            }

            case "rules" -> {
                title = "Detection Rules";
                subtitle = "Configure active threat detection policies";
            }

            case "audit" -> {
                title = "Administrator Audit Logs";
                subtitle = "Review administrative activities";
            }

            case "blocks" -> {
                title = "IP Block Management";
                subtitle = "Manage automatically and manually blocked clients";
            }

            default -> {
                title = "Security Overview";
                subtitle = "Live application security monitoring";
            }
        }

        headerTitle.setText(title);
        headerSubtitle.setText(subtitle);

        contentHost.getChildren().setAll(selected);

        selected.setOpacity(0);

        FadeTransition fade = new FadeTransition(
            Duration.millis(230),
            selected
        );

        fade.setFromValue(0);
        fade.setToValue(1);
        fade.play();

        refreshCurrentView();
    }

    // ========================================================
    // OVERVIEW
    // ========================================================

    private VBox metricCard(
            String caption,
            Label value,
            String description,
            String symbol) {

        VBox card = new VBox(12);
        card.getStyleClass().add("metric-card");
        card.setPadding(new Insets(20));

        HBox heading = new HBox();
        heading.setAlignment(Pos.CENTER_LEFT);

        Label icon = label(symbol, "metric-icon");
        Label title = label(caption, "metric-caption");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        heading.getChildren().addAll(
            title, spacer, icon
        );

        value.getStyleClass().add("metric-value");

        card.getChildren().addAll(
            heading,
            value,
            label(description, "metric-description")
        );

        HBox.setHgrow(card, Priority.ALWAYS);

        return card;
    }

    private ScrollPane createOverview() {

        VBox page = page();

        page.getChildren().add(
            sectionHeader(
                "Command Overview",
                "Real-time security posture and gateway activity."
            )
        );

        totalValue = new Label("—");
        blockedValue = new Label("—");
        flaggedValue = new Label("—");
        activeValue = new Label("—");

        HBox metrics = new HBox(15);

        metrics.getChildren().addAll(
            metricCard(
                "TOTAL EVENTS",
                totalValue,
                "Recorded security activity",
                "◈"
            ),
            metricCard(
                "BLOCKED",
                blockedValue,
                "Requests prevented",
                "⊘"
            ),
            metricCard(
                "FLAGGED",
                flaggedValue,
                "Suspicious requests",
                "⚑"
            ),
            metricCard(
                "ACTIVE BLOCKS",
                activeValue,
                "Currently restricted IPs",
                "◉"
            )
        );

        recentTable = createTable(List.of(
            "occurred_at",
            "client_ip",
            "threat_type",
            "risk_score",
            "action"
        ));

        recentTable.setPrefHeight(370);

        threatChart = new VBox(14);

        VBox recentPanel = surface(
            "Recent Security Activity",
            recentTable
        );

        VBox threatPanel = surface(
            "Threat Breakdown",
            threatChart
        );

        threatPanel.setPrefWidth(340);
        threatPanel.setMinWidth(300);

        HBox lower = new HBox(16, recentPanel, threatPanel);

        HBox.setHgrow(recentPanel, Priority.ALWAYS);

        page.getChildren().addAll(
            metrics,
            lower
        );

        return scrollPage(page);
    }

    private void loadOverview() {

        execute(
            "Refreshing overview",
            api::stats,
            stats -> {

                totalValue.setText(
                    stats.path("totalEvents").asText("0")
                );

                blockedValue.setText(
                    stats.path("blockedEvents").asText("0")
                );

                flaggedValue.setText(
                    stats.path("flaggedEvents").asText("0")
                );

                activeValue.setText(
                    stats.path("activeBlocks").asText("0")
                );

                setRows(
                    recentTable,
                    jsonRows(stats.path("recentEvents"))
                );

                updateThreatChart(
                    stats.path("threatBreakdown")
                );
            }
        );
    }

    private void updateThreatChart(JsonNode data) {

        threatChart.getChildren().clear();

        int max = 1;

        for (JsonNode item : data) {
            max = Math.max(
                max,
                item.path("total").asInt(0)
            );
        }

        if (!data.elements().hasNext()) {

            threatChart.getChildren().add(
                label("No recorded threats yet.", "muted-small")
            );

            return;
        }

        for (JsonNode item : data) {

            String threat = item.path("threat_type").asText();
            int count = item.path("total").asInt();

            VBox row = new VBox(7);

            HBox heading = new HBox();
            heading.setAlignment(Pos.CENTER_LEFT);

            Label name = label(threat, "chart-label");
            Label value = label(
                String.valueOf(count),
                "chart-value"
            );

            Region spacer = new Region();
            HBox.setHgrow(spacer, Priority.ALWAYS);

            heading.getChildren().addAll(
                name, spacer, value
            );

            ProgressBar bar = new ProgressBar(
                count / (double) max
            );

            bar.setMaxWidth(Double.MAX_VALUE);
            bar.getStyleClass().add("threat-progress");

            row.getChildren().addAll(
                heading,
                bar
            );

            threatChart.getChildren().add(row);
        }
    }

    // ========================================================
    // SECURITY EVENTS
    // ========================================================

    private ScrollPane createEvents() {

        VBox page = page();

        page.getChildren().add(
            sectionHeader(
                "Security Event Monitoring",
                "Review detected threats, severity and gateway decisions."
            )
        );

        eventThreatFilter = new ComboBox<>();

        eventThreatFilter.getItems().addAll(
            "ALL",
            "SQL_INJECTION",
            "CROSS_SITE_SCRIPTING",
            "BRUTE_FORCE",
            "SUSPICIOUS_REQUEST"
        );

        eventThreatFilter.setValue("ALL");

        eventActionFilter = new ComboBox<>();

        eventActionFilter.getItems().addAll(
            "ALL",
            "ALLOW",
            "BLOCK",
            "FLAG"
        );

        eventActionFilter.setValue("ALL");

        Button apply = button(
            "Apply Filters",
            "primary-button"
        );

        apply.setOnAction(event -> loadEvents());

        HBox filters = new HBox(13);

        filters.setAlignment(Pos.CENTER_LEFT);
        filters.getStyleClass().add("filter-panel");
        filters.setPadding(new Insets(17));

        filters.getChildren().addAll(
            label("THREAT TYPE", "field-label"),
            eventThreatFilter,
            label("ACTION", "field-label"),
            eventActionFilter,
            apply
        );

        eventsTable = createTable(List.of(
            "occurred_at",
            "client_ip",
            "http_method",
            "request_path",
            "threat_type",
            "risk_level",
            "risk_score",
            "action"
        ));

        VBox tablePanel = surface(
            "Recorded Events",
            eventsTable
        );

        VBox.setVgrow(eventsTable, Priority.ALWAYS);

        page.getChildren().addAll(
            filters,
            tablePanel
        );

        return scrollPage(page);
    }

    private void loadEvents() {

        if (eventsTable == null) return;

        String threat = eventThreatFilter.getValue();
        String action = eventActionFilter.getValue();

        execute(
            "Loading security events",
            () -> api.events(threat, action),
            data -> setRows(eventsTable, jsonRows(data))
        );
    }

    // ========================================================
    // DETECTION RULES
    // ========================================================

    private ScrollPane createRules() {

        VBox page = page();

        page.getChildren().add(
            sectionHeader(
                "Detection Rule Management",
                "Adjust detection thresholds and enable or disable security rules."
            )
        );

        rulesTable = createTable(List.of(
            "rule_id",
            "rule_name",
            "threat_type",
            "threshold",
            "enabled"
        ));

        rulesTable.getSelectionModel()
            .selectedItemProperty()
            .addListener((obs, oldRow, row) -> {

                if (row == null) return;

                ruleThreshold.setText(
                    row.getOrDefault("threshold", "")
                );

                String state = row.getOrDefault("enabled", "false");

                ruleEnabled.setSelected(
                    "true".equalsIgnoreCase(state)
                    || "1".equals(state)
                );

                ruleStatus.setText(
                    "Selected: " +
                    row.getOrDefault("threat_type", "")
                );
            });

        VBox editor = new VBox(15);
        editor.getStyleClass().add("surface-card");
        editor.setPadding(new Insets(22));

        ruleThreshold = new TextField();
        ruleThreshold.setPromptText("Threshold (1–100)");
        ruleThreshold.setMaxWidth(210);

        ruleEnabled = new CheckBox("Enable detection rule");

        Button save = button(
            "Save Rule  →",
            "primary-button"
        );

        save.setOnAction(event -> saveRule());

        ruleStatus = label(
            "Select a rule to edit.",
            "inline-status"
        );

        HBox controls = new HBox(15);

        controls.setAlignment(Pos.CENTER_LEFT);

        controls.getChildren().addAll(
            ruleThreshold,
            ruleEnabled,
            save
        );

        editor.getChildren().addAll(
            label("Rule Configuration", "section-title"),
            controls,
            ruleStatus
        );

        page.getChildren().addAll(
            surface("Active Detection Rules", rulesTable),
            editor
        );

        return scrollPage(page);
    }

    private void loadRules() {

        execute(
            "Loading detection rules",
            api::rules,
            data -> setRows(rulesTable, jsonRows(data))
        );
    }

    private void saveRule() {

        Map<String, String> selected =
            rulesTable.getSelectionModel().getSelectedItem();

        if (selected == null) {

            ruleStatus.setText("Select a rule first.");
            return;
        }

        final long id;
        final int threshold;

        try {

            id = Long.parseLong(selected.get("rule_id"));

            threshold = Integer.parseInt(
                ruleThreshold.getText().trim()
            );

            if (threshold < 1 || threshold > 100) {
                throw new IllegalArgumentException(
                    "Threshold must be between 1 and 100."
                );
            }

        } catch (Exception ex) {

            ruleStatus.setText(
                "Enter a valid threshold between 1 and 100."
            );

            return;
        }

        final boolean enabled = ruleEnabled.isSelected();

        ruleStatus.setText("Saving and verifying rule...");

        execute(
            "Saving detection rule",

            () -> {

                api.updateRule(id, threshold, enabled);

                JsonNode refreshed = api.rules();

                JsonNode saved = null;

                for (JsonNode rule : refreshed) {

                    if (rule.path("rule_id").asLong(-1) == id) {
                        saved = rule;
                        break;
                    }
                }

                if (saved == null
                        || saved.path("threshold").asInt(-1) != threshold
                        || saved.path("enabled").asBoolean() != enabled) {

                    throw new IllegalStateException(
                        "Saved rule could not be verified."
                    );
                }

                return refreshed;
            },

            refreshed -> {

                setRows(
                    rulesTable,
                    jsonRows(refreshed)
                );

                ruleStatus.setText(
                    "SUCCESS: Rule saved and verified."
                );
            },

            ex -> ruleStatus.setText(
                "FAILED: " + errorMessage(ex)
            )
        );
    }

    // ========================================================
    // AUDIT LOGS
    // ========================================================

    private ScrollPane createAudit() {

        VBox page = page();

        page.getChildren().add(
            sectionHeader(
                "Administrator Audit Trail",
                "Track administrative logins, configuration changes and security operations."
            )
        );

        auditTable = createTable(List.of(
            "audit_id",
            "admin_username",
            "operation",
            "details",
            "occurred_at"
        ));

        VBox tablePanel = surface(
            "Administrative Activities",
            auditTable
        );

        page.getChildren().add(tablePanel);

        return scrollPage(page);
    }

    private void loadAudit() {

        execute(
            "Loading audit logs",
            api::auditLogs,
            data -> setRows(auditTable, jsonRows(data))
        );
    }

    // ========================================================
    // IP BLOCK MANAGEMENT
    // ========================================================

    private ScrollPane createBlocks() {

        VBox page = page();

        page.getChildren().add(
            sectionHeader(
                "IP Block Management",
                "Review restricted clients and manually deactivate IP blocks."
            )
        );

        blocksTable = createTable(List.of(
            "block_id",
            "client_ip",
            "reason",
            "blocked_at",
            "expires_at",
            "status"
        ));

        Button unblock = button(
            "Unblock Selected IP",
            "danger-button"
        );

        unblock.setOnAction(event -> unblockSelected());

        VBox tablePanel = surface(
            "Client Protection Records",
            blocksTable,
            unblock
        );

        page.getChildren().add(tablePanel);

        return scrollPage(page);
    }

    private void loadBlocks() {

        execute(
            "Loading IP blocks",
            api::blocks,
            data -> setRows(blocksTable, jsonRows(data))
        );
    }

    private void unblockSelected() {

        Map<String, String> selected =
            blocksTable.getSelectionModel().getSelectedItem();

        if (selected == null) {
            setStatus("Select an IP block first.");
            return;
        }

        long id = Long.parseLong(
            selected.get("block_id")
        );

        String ip = selected.get("client_ip");

        Alert confirmation = new Alert(
            Alert.AlertType.CONFIRMATION,
            "Deactivate the IP block for " + ip + "?"
        );

        confirmation.initOwner(stage);
        confirmation.setTitle("WebShield | IP Protection");
        confirmation.setHeaderText("Confirm IP Unblock");

        if (confirmation.showAndWait().orElse(
                ButtonType.CANCEL) != ButtonType.OK) {
            return;
        }

        execute(
            "Unblocking client IP",
            () -> api.unblock(id),
            response -> {

                loadBlocks();
                loadOverview();

                setStatus("IP block deactivated: " + ip);
            }
        );
    }

    // ========================================================
    // TABLE UTILITIES
    // ========================================================

    private TableView<Map<String, String>> createTable(
            List<String> columns) {

        TableView<Map<String, String>> table =
            new TableView<>();

        table.getStyleClass().add("security-table");

        table.setColumnResizePolicy(
            TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN
        );

        table.setFixedCellSize(44);

        for (String key : columns) {

            String title = key
                .replace("_", " ")
                .toUpperCase(Locale.ROOT);

            TableColumn<Map<String, String>, String> column =
                new TableColumn<>(title);

            column.setCellValueFactory(data ->
                new ReadOnlyStringWrapper(
                    data.getValue().getOrDefault(key, "")
                )
            );

            column.setMinWidth(95);
            column.setPrefWidth(
                Math.max(125, 1100.0 / columns.size())
            );

            table.getColumns().add(column);
        }

        table.setPlaceholder(
            label("No records available.", "muted-small")
        );

        return table;
    }

    private List<Map<String, String>> jsonRows(JsonNode data) {

        List<Map<String, String>> rows = new ArrayList<>();

        for (JsonNode item : data) {

            Map<String, String> row = new HashMap<>();

            item.fields().forEachRemaining(entry ->
                row.put(
                    entry.getKey(),
                    entry.getValue().asText("")
                )
            );

            rows.add(row);
        }

        return rows;
    }

    private void setRows(
            TableView<Map<String, String>> table,
            List<Map<String, String>> rows) {

        table.setItems(
            FXCollections.observableArrayList(rows)
        );
    }

    // ========================================================
    // REFRESH / LOGOUT
    // ========================================================

    private void refreshCurrentView() {

        switch (currentView) {

            case "events" -> loadEvents();

            case "rules" -> loadRules();

            case "audit" -> loadAudit();

            case "blocks" -> loadBlocks();

            default -> loadOverview();
        }
    }

    private void logout() {

        stopAnimations();

        Thread worker = new Thread(() -> {

            try {
                api.logout();
            } catch (Exception ignored) {
                // Local session is discarded regardless.
            }

            Platform.runLater(() -> {
                username = null;
                showLogin();
            });

        }, "webshield-logout");

        worker.setDaemon(true);
        worker.start();
    }

    public static void main(String[] args) {
        launch(args);
    }
}