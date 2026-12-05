package org.example.aisecurityscanner.service;


import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import org.example.aisecurityscanner.model.AuditState;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class WorkspaceTools {

    private final String owner;
    private final String repo;
    private final String commitSha;
    private final Map<String, String> workspaceFiles;
    private final WorkspaceService workspaceService;

    public WorkspaceTools(AuditState state, WorkspaceService workspaceService) {
        this.owner = state.owner();
        this.repo = state.repo();
        this.commitSha = state.commitSha();
        this.workspaceFiles = new ConcurrentHashMap<>(state.workspaceFiles());
        this.workspaceService = workspaceService;
    }

    @Tool("Lists all files currently loaded in the workspace with their total line counts.")
    public String listWorkspaceFiles() {
        return workspaceFiles.entrySet().stream()
                .map(e -> e.getKey() + " (" + e.getValue().split("\n").length + " lines)")
                .collect(Collectors.joining("\n"));
    }

    @Tool("Reads a specific line range (max 120 lines) from a repository file. Fetches lazily from GitHub if not yet cached.")
    public String readFileSlice(
            @P("Repository file path") String path,
            @P("1-based start line") int startLine,
            @P("1-based end line") int endLine) {

        String content = workspaceFiles.computeIfAbsent(
                path, p -> workspaceService.fetchRawFile(owner, repo, p, commitSha)
        );
        String[] lines = content.split("\n");
        int start = Math.max(1, startLine);
        int end = Math.min(lines.length, Math.min(start + 120, endLine));

        StringBuilder sb = new StringBuilder();
        for (int i = start; i <= end; i++) {
            sb.append(i).append(": ").append(lines[i - 1]).append("\n");
        }
        return sb.toString();
    }

    @Tool("Searches all loaded workspace files for a regex or keyword (e.g., class definitions, method callers, or SQL/shell sinks).")
    public String grepWorkspace(@P("Search keyword or regex pattern") String pattern) {
        if (pattern == null || pattern.isBlank()) {
            return "No search pattern provided.";
        }

        List<String> matches = new ArrayList<>();
        for (Map.Entry<String, String> entry : workspaceFiles.entrySet()) {
            String[] lines = entry.getValue().split("\n");
            for (int i = 0; i < lines.length; i++) {
                if (lines[i].contains(pattern) || lines[i].matches(".*" + pattern + ".*")) {
                    matches.add(entry.getKey() + ":" + (i + 1) + ": " + lines[i].trim());
                }
            }
        }

        if (matches.isEmpty()) {
            return "No matches found in workspace for pattern: " + pattern;
        }
        return String.join("\n", matches);
    }
}