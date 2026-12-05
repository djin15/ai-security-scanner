package org.example.aisecurityscanner.service;

import org.example.aisecurityscanner.model.AuditState;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class WorkspaceService {

    private final RestClient githubClient;

    public WorkspaceService(@Value("${github.token}") String githubToken) {
        this.githubClient = RestClient.builder()
                .baseUrl("https://api.github.com")
                .defaultHeader("Authorization", "Bearer " + githubToken)
                .defaultHeader("Accept", "application/vnd.github+json")
                .build();
    }

    /**
     * Node 1 logic: Hydrates the commit diff and pre-loads changed source files into memory
     * without involving an LLM.
     */
    public Map<String, Object> hydrateWorkspace(AuditState state) {
        JsonNode commitJson = githubClient.get()
                .uri("/repos/{owner}/{repo}/commits/{sha}", state.owner(), state.repo(), state.commitSha())
                .retrieve()
                .body(JsonNode.class);

        StringBuilder diffSummary = new StringBuilder();
        Map<String, String> files = new ConcurrentHashMap<>();

        if (commitJson != null && commitJson.has("files")) {
            for (JsonNode fileNode : commitJson.get("files")) {
                String filename = fileNode.get("filename").asText();
                // Skip lockfiles and generated noise
                if (filename.endsWith("-lock.json") || filename.endsWith(".lock") || filename.endsWith(".min.js")) {
                    continue;
                }
                String patch = fileNode.has("patch") ? fileNode.get("patch").asText() : "[Binary or large file]";
                diffSummary.append("=== FILE: ").append(filename).append(" ===\n")
                        .append(patch).append("\n\n");

                if (!"removed".equals(fileNode.get("status").asText())) {
                    files.put(filename, fetchRawFile(state.owner(),state.repo(), filename, state.commitSha()));
                }
            }
        }

        return Map.of(
                "commitDiff", diffSummary.toString(),
                "workspaceFiles", files,
                "iteration", 0
        );
    }

    public String fetchRawFile(String owner, String repo, String path, String sha) {
        try {
            String body = githubClient.get()
                    .uri(uriBuilder -> uriBuilder
                            .path("/repos/{owner}/{repo}/contents/{path}")
                            .queryParam("ref", sha)
                            .build(owner, repo, path))
                    .header("Accept", "application/vnd.github.raw+json")
                    .retrieve()
                    .body(String.class);
            return (body == null || body.isBlank()) ? "// File is empty: " + path : body;
        } catch (Exception e) {
            return "// File not found or unreadable: " + path + " (" + e.getMessage() + ")";
        }
    }
}