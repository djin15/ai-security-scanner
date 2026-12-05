package org.example.aisecurityscanner.controller;

import org.bsc.langgraph4j.CompiledGraph;
import org.bsc.langgraph4j.GraphInput;
import org.bsc.langgraph4j.RunnableConfig;
import org.example.aisecurityscanner.model.*;
import org.example.aisecurityscanner.service.GitHubPrReviewService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api/v1/security")
public class SecurityScanController {

    private final CompiledGraph<AuditState> auditGraph;
    private final GitHubPrReviewService prReviewService;
    private final String expectedApiKey;

    public SecurityScanController(
            CompiledGraph<AuditState> auditGraph,
            GitHubPrReviewService prReviewService,
            @Value("${scanner.api-key}") String expectedApiKey) {
        this.auditGraph = auditGraph;
        this.prReviewService = prReviewService;
        this.expectedApiKey = expectedApiKey;
    }

    @PostMapping("/scan")
    public ResponseEntity<ScanVerdict> scanCommit(
            @RequestHeader("X-Scanner-Key") String apiKey,
            @RequestBody ScanRequest request) {

        if (!MessageDigest.isEqual(
                expectedApiKey.getBytes(StandardCharsets.UTF_8),
                apiKey.getBytes(StandardCharsets.UTF_8))) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        Optional<AuditState> finalState = auditGraph.invoke(
                GraphInput.args(Map.of(
                        "owner", request.owner(),
                        "repo", request.repo(),
                        "commitSha", request.commitSha()
                )),
                RunnableConfig.builder().build()
        );

        ScanVerdict verdict = finalState
                .flatMap(AuditState::finalVerdict)
                .orElse(new ScanVerdict(false, "Audit graph terminated unexpectedly without a verdict.", List.of()));

        // Post inline review comments if triggered from a Pull Request
        prReviewService.postReviewIfPullRequest(
                request.owner(),
                request.repo(),
                request.commitSha(),
                request.prNumber(),
                verdict
        );

        return ResponseEntity.ok(verdict);
    }
}