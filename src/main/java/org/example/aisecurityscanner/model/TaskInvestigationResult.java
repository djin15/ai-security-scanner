package org.example.aisecurityscanner.model;

import java.io.Serializable;
import java.util.List;

public record TaskInvestigationResult(
        boolean vulnerable,
        List<VulnerabilityFinding> findings
) implements Serializable {}