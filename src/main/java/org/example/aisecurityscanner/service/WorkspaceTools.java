package org.example.aisecurityscanner.service;

import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import org.example.aisecurityscanner.model.AuditState;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

public class WorkspaceTools {

    private static final int MAX_MATCHES = 50;

    private final AuditState state;
    private final WorkspaceService workspaceService;
    private final Map<String, String> fileCache = new ConcurrentHashMap<>();

    public WorkspaceTools(AuditState state, WorkspaceService workspaceService) {
        this.state = state;
        this.workspaceService = workspaceService;
        if (state != null && state.workspaceFiles() != null) {
            this.fileCache.putAll(state.workspaceFiles());
        }
    }

    @Tool("Lists all scannable files currently loaded in the workspace.")
    public String listWorkspaceFiles() {
        if (fileCache.isEmpty()) {
            return "No scannable workspace files loaded.";
        }
        return String.join("\n", fileCache.keySet());
    }

    @Tool("Reads a 1-based inclusive line range from a file in the repository.")
    public String readFileSlice(
            @P("Repository-relative file path") String path,
            @P("1-based start line") int startLine,
            @P("1-based end line") int endLine) {

        if (path == null || path.isBlank()) {
            return "// Invalid file path";
        }

        String content = fileCache.computeIfAbsent(path, p -> {
            if (!WorkspaceService.isScannableFile(p)) {
                return "// Skipped non-code or media file: " + p;
            }
            return (state != null && workspaceService != null)
                    ? workspaceService.fetchRawFile(state.owner(), state.repo(), p, state.commitSha())
                    : "// File not loaded: " + p;
        });

        if (content.startsWith("//")) {
            return content;
        }

        String[] lines = content.split("\n", -1);
        int start = Math.max(1, startLine);
        int end = Math.min(lines.length, Math.max(start, Math.min(endLine, start + 250)));

        StringBuilder sb = new StringBuilder();
        for (int i = start - 1; i < end; i++) {
            sb.append(i + 1).append(": ").append(lines[i]).append("\n");
        }
        return sb.toString();
    }

    @Tool("Searches all loaded workspace files for a regex or literal pattern and returns matching file:line entries.")
    public String grepWorkspace(@P("Regex or text pattern to search") String pattern) {
        if (pattern == null || pattern.isBlank()) {
            return "Empty search pattern.";
        }

        Pattern compiled;
        try {
            compiled = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
        } catch (Exception e) {
            compiled = Pattern.compile(Pattern.quote(pattern), Pattern.CASE_INSENSITIVE);
        }

        StringBuilder matches = new StringBuilder();
        int matchCount = 0;

        for (Map.Entry<String, String> entry : fileCache.entrySet()) {
            String[] lines = entry.getValue().split("\n", -1);
            for (int i = 0; i < lines.length; i++) {
                if (compiled.matcher(lines[i]).find()) {
                    matches.append(entry.getKey()).append(":").append(i + 1)
                            .append(": ").append(lines[i].trim()).append("\n");
                    matchCount++;
                    if (matchCount >= MAX_MATCHES) {
                        matches.append("... (truncated after ").append(MAX_MATCHES).append(" matches)\n");
                        return matches.toString();
                    }
                }
            }
        }
        return matches.isEmpty() ? "No matches found for pattern: " + pattern : matches.toString();
    }
}