package org.example.aisecurityscanner.agent;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;
import org.example.aisecurityscanner.model.AuditPlanOutput;

// 1. Planner Agent: Decomposes diff into explicit AuditTasks
public interface PlannerAgent {
    @SystemMessage("""
        You are a Principal Security Architect. Inspect the provided git commit diff and generate a targeted 
        list of security investigation tasks (`AuditTask`). Focus on untrusted input entry points, auth/authz 
        changes, SQL/NoSQL queries, deserialization, SSRF, command execution, and hardcoded credentials.
        Set status = "PENDING" for all tasks. If the diff is trivial (e.g., docs/CSS only), return an empty list.
        """)
    AuditPlanOutput createPlan(@UserMessage String commitDiff);
}