CREATE DATABASE IF NOT EXISTS webshield_db;
USE webshield_db;

CREATE TABLE IF NOT EXISTS APP_USERS (
    user_id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS USER_PROFILES (
    profile_id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL UNIQUE,
    full_name VARCHAR(150),
    phone VARCHAR(20),
    address VARCHAR(500),
    FOREIGN KEY (user_id) REFERENCES APP_USERS(user_id)
);

CREATE TABLE IF NOT EXISTS SECURITY_EVENTS (
    event_id CHAR(36) PRIMARY KEY,
    request_id VARCHAR(36),
    client_ip VARCHAR(45),
    http_method VARCHAR(10),
    request_path VARCHAR(1000),
    threat_type VARCHAR(50),
    risk_level VARCHAR(20),
    risk_score INT,
    action VARCHAR(20),
    description VARCHAR(1000),
    occurred_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_event_time (occurred_at),
    INDEX idx_event_action (action),
    INDEX idx_event_ip (client_ip)
);

CREATE TABLE IF NOT EXISTS DETECTION_RULES (
    rule_id BIGINT PRIMARY KEY AUTO_INCREMENT,
    rule_name VARCHAR(100) NOT NULL,
    threat_type VARCHAR(50) NOT NULL,
    threshold INT NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS BLOCKED_CLIENTS (
    block_id BIGINT PRIMARY KEY AUTO_INCREMENT,
    client_ip VARCHAR(45) NOT NULL,
    reason VARCHAR(500),
    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NULL,
    active BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS ADMIN_USERS (
    admin_id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS AUDIT_LOGS (
    audit_id BIGINT PRIMARY KEY AUTO_INCREMENT,
    admin_username VARCHAR(100),
    operation VARCHAR(100),
    details VARCHAR(1000),
    occurred_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO DETECTION_RULES
(rule_name, threat_type, threshold, enabled)
VALUES
('SQL Injection Detection', 'SQL_INJECTION', 65, TRUE),
('XSS Detection', 'CROSS_SITE_SCRIPTING', 65, TRUE);
