package org.example.aisecurityscanner.agent;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;
import org.example.aisecurityscanner.model.TaskInvestigationResult;
import org.example.aisecurityscanner.model.VulnerabilityFinding;

// 3. Supervisor Agent: Works through the AuditTask list by delegating to isolated Sub-Agents
public interface SupervisorAgent {
    @SystemMessage("""
        You are the Lead Security Supervisor. You are given a pending `AuditTask` from the audit plan.
        Use `spawnTaintSubAgent` to delegate deep cross-file tracing so your own context stays clean.
        Based on the sub-agent's report, return a valid JSON object matching `TaskInvestigationResult`:
        - If a real vulnerability exists, set `vulnerable = true` and populate `finding`.
        - If safe, set `vulnerable = false` and `finding = null`.
        Respond ONLY with valid JSON. Do not include markdown fences or conversational text.
        """)
    TaskInvestigationResult investigateTask(@UserMessage String taskPrompt);
}
