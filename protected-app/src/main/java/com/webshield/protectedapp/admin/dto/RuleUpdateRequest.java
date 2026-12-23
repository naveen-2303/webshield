package com.webshield.protectedapp.admin.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

public record RuleUpdateRequest(
    @NotNull @Min(1) @Max(100) Integer threshold,
    @NotNull Boolean enabled
) {}