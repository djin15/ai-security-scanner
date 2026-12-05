package org.example.aisecurityscanner.service;

import org.example.aisecurityscanner.model.AuditState;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class WorkspaceService {

    private static final int MAX_FILE_BYTES = 200_000; // Skip files > 200 KB

    private static final Set<String> ALLOWED_EXTENSIONS = Set.of(
            // Backend & Systems
            ".java", ".kt", ".kts", ".scala", ".groovy",
            ".py", ".go", ".rs", ".c", ".cpp", ".cc", ".h", ".hpp",
            ".cs", ".fs", ".rb", ".php", ".swift", ".dart",
            // Web & Frontend
            ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
            ".vue", ".svelte", ".html", ".htm", ".jsp", ".ejs", ".hbs", ".mustache",
            // Data, Query & API Schemas
            ".sql", ".graphql", ".gql", ".proto",
            // Shell, CI/CD, IaC & Config
            ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
//            ".yml", ".yaml", ".json", ".xml", ".toml", ".ini", ".properties", ".conf",
            ".tf", ".hcl", ".bicep"
    );

    // Exact filenames without standard code extensions that still carry security risk
    private static final Set<String> ALLOWED_EXACT_FILENAMES = Set.of(
            "dockerfile", "makefile", "jenkinsfile", "procfile", ".env", ".htaccess"
    );

    private final RestClient githubClient;

    public WorkspaceService(@Value("${github.token}") String githubToken) {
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

    /**
     * Node 1 logic: Hydrates the commit diff and pre-loads changed source files into memory
     * without involving an LLM.
     */
    public Map<String, Object> hydrateWorkspace(AuditState state) {
        Thread.interrupted();

        JsonNode commitJson = githubClient.get()
                .uri("/repos/{owner}/{repo}/commits/{sha}", state.owner(), state.repo(), state.commitSha())
                .retrieve()
                .body(JsonNode.class);

        StringBuilder diffSummary = new StringBuilder();
        Map<String, String> files = new ConcurrentHashMap<>();

        if (commitJson != null && commitJson.has("files")) {
            for (JsonNode fileNode : commitJson.get("files")) {
                String filename = fileNode.path("filename").asText("");
                if (filename.isEmpty() || !isScannableFile(filename)) {
                    continue;
                }

                // GitHub omits "patch" for binary files or very large diffs
                if (!fileNode.has("patch")) {
                    continue;
                }

                String patch = fileNode.get("patch").asText();
                if (patch.length() > MAX_FILE_BYTES) {
                    continue;
                }

                diffSummary.append("=== FILE: ").append(filename).append(" ===\n")
                        .append(patch).append("\n\n");

                if (!"removed".equals(fileNode.path("status").asText(""))) {
                    files.put(filename, fetchRawFile(state.owner(), state.repo(), filename, state.commitSha()));
                }
            }
        }

        return Map.of(
                "commitDiff", diffSummary.toString(),
                "workspaceFiles", files,
                "iteration", 0
        );
    }

    public static boolean isScannableFile(String filepath) {
        String lowerPath = filepath.toLowerCase(Locale.ROOT);

        // Exclude lockfiles and minified bundles even though they end in .json / .js
        if (lowerPath.endsWith("-lock.json")
                || lowerPath.endsWith(".lock")
                || lowerPath.endsWith(".min.js")
                || lowerPath.endsWith(".min.css")) {
            return false;
        }

        String baseName = lowerPath.contains("/")
                ? lowerPath.substring(lowerPath.lastIndexOf('/') + 1)
                : lowerPath;

        if (ALLOWED_EXACT_FILENAMES.contains(baseName) || baseName.startsWith("dockerfile.")) {
            return true;
        }

        int dotIdx = baseName.lastIndexOf('.');
        if (dotIdx < 0) {
            return false;
        }
        return ALLOWED_EXTENSIONS.contains(baseName.substring(dotIdx));
    }

    public String fetchRawFile(String owner, String repo, String path, String sha) {
        if (!isScannableFile(path)) {
            return "// Skipped non-code or media file: " + path;
        }
        try {
            Thread.interrupted();
            String body = githubClient.get()
                    .uri(uriBuilder -> uriBuilder
                            .path("/repos/{owner}/{repo}/contents/{path}")
                            .queryParam("ref", sha)
                            .build(owner, repo, path))
                    .header("Accept", "application/vnd.github.raw+json")
                    .retrieve()
                    .body(String.class);
            if (body == null || body.isBlank()) {
                return "// File is empty: " + path;
            }
            if (body.length() > MAX_FILE_BYTES) {
                return "// File exceeds size limit (" + body.length() + " chars): " + path;
            }
            return body;
        } catch (Exception e) {
            return "// File not found or unreadable: " + path + " (" + e.getMessage() + ")";
        }
    }
}