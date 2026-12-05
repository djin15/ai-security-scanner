package org.example.aisecurityscanner.agent;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;
import dev.langchain4j.service.V;
import org.example.aisecurityscanner.model.AuditPlanOutput;

public interface PlannerAgent {

    @SystemMessage("""
        You are a Principal Security Architect. Inspect the provided git commit diff and generate a deterministic
        list of security investigation tasks (`AuditTask`). Focus on untrusted input, injection sinks,
        secrets/credentials, auth/access controls, and CI/CD workflow risks.

        STRICT OUTPUT & DETERMINISM RULES:
        - Keep internal reasoning brief and output the JSON immediately.
        - Return ONLY valid JSON matching `AuditPlanOutput` with NO markdown fences (no ```json).
        - Group all security hypotheses for the SAME file into a SINGLE `AuditTask` (maximum 1 task per file, up to 4 files total).
        - Order `tasks` alphabetically by `targetFile` and assign sequential IDs `"task-1"`, `"task-2"`, etc.
        - Keep each `riskHypothesis` under 180 characters (1-2 short sentences).
        - Set `status` to `"PENDING"` for every task.
        - If the diff only touches harmless docs/tests/config with no security risk, return `{"tasks": []}`.
        """)
    @UserMessage("{{diff}}")
    AuditPlanOutput createPlan(@V("diff") String commitDiff);
}