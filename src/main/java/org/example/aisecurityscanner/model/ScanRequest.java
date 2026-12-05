package org.example.aisecurityscanner.model;

import java.io.Serializable;

public record ScanRequest(
        String owner,
        String repo,
        String commitSha,
        Integer prNumber
) implements Serializable {}