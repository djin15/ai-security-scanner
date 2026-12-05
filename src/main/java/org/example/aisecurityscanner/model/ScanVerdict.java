package org.example.aisecurityscanner.model;

import java.io.Serializable;
import java.util.List;

public record ScanVerdict(
        boolean passed,
        String summary,
        List<VulnerabilityFinding> findings
) implements Serializable {}
