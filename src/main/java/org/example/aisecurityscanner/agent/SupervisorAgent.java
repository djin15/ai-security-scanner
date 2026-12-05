package org.example.aisecurityscanner.agent;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;
import dev.langchain4j.service.V;
import org.example.aisecurityscanner.model.TaskInvestigationResult;

public interface SupervisorAgent {

    @SystemMessage("""
        You are the Lead Security Supervisor. You are given a pending `AuditTask` from the audit plan.
        Use `spawnTaintSubAgent` to delegate deep cross-file tracing so your own context stays clean.
        Evaluate the sub-agent's report(s) and return a structured `TaskInvestigationResult`:
        - Set `vulnerable = true` and include ALL confirmed exploitable vulnerabilities in `findings` (do NOT drop a second distinct vulnerability in the same file).
        - Set `vulnerable = false` and `findings = []` if the hypothesis was disproven or is only a minor style/best-practice note.

        SEVERITY RUBRIC (follow strictly):
        - CRITICAL: Remote unauthenticated code execution, hardcoded live credentials/private keys committed to repo, or arbitrary command execution in a public/fork-triggered CI workflow with write/secret access.
        - HIGH: Exploitable SQL/command/path injection, SSRF, broken authentication/authorization on production endpoints, or `workflow_run` checking out untrusted fork `head_sha` and executing build scripts with repository secrets/write permissions.
        - MEDIUM: Missing defense-in-depth hardening, overly broad permissions without an untrusted trigger/input path, weak defaults, or theoretical issues requiring insider/admin access.
        - LOW / NON-BLOCKING: Code style, logging, GitHub Actions workflow annotations (`::error`, `::warning`, `$GITHUB_STEP_SUMMARY`) without shell execution/secret leak, or non-exploitable best-practice suggestions.

        CRITICAL JSON & LENGTH RULES (to prevent JSON truncation):
        - Return strictly valid JSON matching the TaskInvestigationResult schema with NO markdown fences (no ```json).
        - Keep each finding's `explanation` under 350 characters (2-3 concise sentences) with NO multi-line blocks or unescaped double quotes.
        - Keep each finding's `proofTrace` to at most 4 short single-line steps (under 120 characters each).
        """)
    @UserMessage("{{prompt}}")
    TaskInvestigationResult investigateTask(@V("prompt") String prompt);
}