package org.example.aisecurityscanner.service;

import org.example.aisecurityscanner.model.ScanVerdict;
import org.example.aisecurityscanner.model.VulnerabilityFinding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class GitHubPrReviewService {

    private static final Logger log = LoggerFactory.getLogger(GitHubPrReviewService.class);
    private static final Pattern HUNK_HEADER = Pattern.compile("^@@ -\\d+(?:,\\d+)? \\+(\\d+)(?:,(\\d+))? @@");
    private final RestClient githubClient;

    public GitHubPrReviewService(@Value("${github.token}") String githubToken) {
        String cleanToken = githubToken == null ? "" : githubToken.replaceFirst("(?i)^Bearer\\s+", "").trim();

        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
        requestFactory.setReadTimeout(Duration.ofSeconds(20));

        this.githubClient = RestClient.builder()
                .requestFactory(requestFactory)
                .baseUrl("https://api.github.com")
                .defaultHeader("Authorization", "Bearer " + cleanToken)
                .defaultHeader("Accept", "application/vnd.github+json")
                .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
                .build();
    }

    public void postReviewIfPullRequest(String owner, String repo, String commitSha, Integer prNumber, ScanVerdict verdict) {
        if (prNumber == null || prNumber <= 0) {
            return; // Skip for non-PR branch pushes
        }

        try {
            // Check PR state first — GitHub rejects review submissions on closed or merged PRs with 422
            if (!isPullRequestOpen(owner, repo, prNumber)) {
                log.info("Skipping GitHub PR review post for {}/{}#{} because PR is not open or state could not be verified",
                        owner, repo, prNumber);
                return;
            }

            // 1. Fetch valid commentable line numbers from the PR diff to avoid 422 errors
            Map<String, Set<Integer>> commentableLinesByFile = fetchPrCommentableLines(owner, repo, prNumber);

            List inlineComments = new ArrayList<>();
            List<VulnerabilityFinding> outOfDiffFindings = new ArrayList<>();

            for (VulnerabilityFinding f : verdict.findings()) {
                Set<Integer> validLines = commentableLinesByFile.getOrDefault(f.filePath(), Set.of());
                if (f.lineNumber() > 0 && validLines.contains(f.lineNumber())) {
                    inlineComments.add(Map.of(
                            "path", f.filePath(),
                            "line", f.lineNumber(),
                            "side", "RIGHT", // Comment on the new/modified version of the file
                            "body", formatInlineBody(f)
                    ));
                } else {
                    outOfDiffFindings.add(f);
                }
            }

            // 2. Build top-level review summary
            StringBuilder reviewBody = new StringBuilder();
            reviewBody.append(verdict.passed() ? "### ✅ AI Security Gate Passed\n\n" : "### 🚨 AI Security Gate Blocked\n\n");
            reviewBody.append(verdict.summary()).append("\n");

            if (!outOfDiffFindings.isEmpty()) {
                reviewBody.append("\n#### Additional Findings (Outside Diff Hunks)\n");
                for (VulnerabilityFinding f : outOfDiffFindings) {
                    reviewBody.append(String.format("- **[%s] %s** (`%s:%d`): %s\n",
                            f.severity(), f.category(), f.filePath(), f.lineNumber(), f.explanation()));
                }
            }

            // Use REQUEST_CHANGES if blocked, COMMENT if passed (or if scanning your own PR)
            String event = verdict.passed() ? "COMMENT" : "REQUEST_CHANGES";

            Map<String, Object> payload = new HashMap<>();
            payload.put("commit_id", commitSha);
            payload.put("body", reviewBody.toString());
            payload.put("event", event);
            if (!inlineComments.isEmpty()) {
                payload.put("comments", inlineComments);
            }

            try {
                githubClient.post()
                        .uri("/repos/{owner}/{repo}/pulls/{pullNumber}/reviews", owner, repo, prNumber)
                        .body(payload)
                        .retrieve()
                        .toBodilessEntity();
            } catch (Exception e) {
                // Fallback: GitHub blocks REQUEST_CHANGES if the PAT owner is the PR author
                if ("REQUEST_CHANGES".equals(event)) {
                    payload.put("event", "COMMENT");
                    githubClient.post()
                            .uri("/repos/{owner}/{repo}/pulls/{pullNumber}/reviews", owner, repo, prNumber)
                            .body(payload)
                            .retrieve()
                            .toBodilessEntity();
                } else {
                    throw e;
                }
            }
        } catch (Exception e) {
            log.warn("Failed to post GitHub PR review for {}/{}#{}: {}", owner, repo, prNumber, e.getMessage());
        }
    }

    private boolean isPullRequestOpen(String owner, String repo, int prNumber) {
        try {
            // Clear spurious interrupt flag from upstream executor if present before calling HttpClient
            Thread.interrupted();
            JsonNode pr = githubClient.get()
                    .uri("/repos/{owner}/{repo}/pulls/{pullNumber}", owner, repo, prNumber)
                    .retrieve()
                    .body(JsonNode.class);
            return pr != null && pr.has("state") && "open".equalsIgnoreCase(pr.get("state").asText());
        } catch (Exception e) {
            log.warn("Unable to check PR open state for {}/{}#{}: {}", owner, repo, prNumber, e.getMessage());
            return false;
        }
    }

    private String formatInlineBody(VulnerabilityFinding f) {
        String trace = (f.proofTrace() == null || f.proofTrace().isEmpty())
                ? "No trace steps provided."
                : String.join("\n> - ", f.proofTrace());

        return """
            **[Security - %s] %s**

            %s

            **Taint / Proof Trace:**
            > - %s
            """.formatted(f.severity(), f.category(), f.explanation(), trace);
    }

    /**
     * Parses unified diff hunk headers (@@ -a,b +c,d @@) on PR files so we only attach
     * inline comments to lines GitHub actually allows commenting on.
     */
    private Map<String, Set<Integer>> fetchPrCommentableLines(String owner, String repo, int prNumber) {
        JsonNode files = githubClient.get()
                .uri("/repos/{owner}/{repo}/pulls/{pullNumber}/files?per_page=100", owner, repo, prNumber)
                .retrieve()
                .body(JsonNode.class);

        Map<String, Set<Integer>> result = new HashMap<>();
        if (files == null || !files.isArray()) return result;

        for (JsonNode file : files) {
            String filename = file.get("filename").asText();
            if (!file.has("patch")) continue;

            Set<Integer> lines = new HashSet<>();
            int currentRightLine = 0;

            for (String diffLine : file.get("patch").asText().split("\n")) {
                Matcher m = HUNK_HEADER.matcher(diffLine);
                if (m.find()) {
                    currentRightLine = Integer.parseInt(m.group(1));
                } else if (diffLine.startsWith("+") && !diffLine.startsWith("+++")) {
                    lines.add(currentRightLine++);
                } else if (!diffLine.startsWith("-")) {
                    // Context line (unchanged line visible inside the diff hunk)
                    lines.add(currentRightLine++);
                }
            }
            result.put(filename, lines);
        }
        return result;
    }
}