package org.example.aisecurityscanner.model;

import java.io.Serializable;

public record TaskInvestigationResult(
        boolean vulnerable,
        VulnerabilityFinding finding // Populated when vulnerable = true; null when vulnerable = false
) implements Serializable {}