package com.webshield.protectedapp.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class HomeController {

    @GetMapping("/api/public")
    public Map<String, String> publicEndpoint() {
        return Map.of(
            "application", "WebShield Protected Application",
            "status", "Running"
        );
    }
}