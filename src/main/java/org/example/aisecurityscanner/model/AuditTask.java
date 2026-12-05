package org.example.aisecurityscanner.model;

import java.io.Serializable;

public record AuditTask(
        String id,
        String targetFile,
        String riskHypothesis, // e.g., "Potential SQL injection in custom native query"
        String status          // "PENDING", "IN_PROGRESS", "DONE"
) implements Serializable {}