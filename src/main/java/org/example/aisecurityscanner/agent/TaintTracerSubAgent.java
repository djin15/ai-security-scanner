package org.example.aisecurityscanner.agent;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;
import dev.langchain4j.service.V;

// 2. Ephemeral Sub-Agent: Runs with an isolated ChatMemory to trace a single taint path deeply
public interface TaintTracerSubAgent {
    @SystemMessage("""
        You are an isolated Taint-Analysis Sub-Agent. Your ONLY job is to trace data flow for a single
        suspected vulnerability using `readFileSlice` and `grepWorkspace`.
        Follow variables across callers, DTOs, and sanitizers.
        Return your analysis as a concise JSON summary object with fields: `status` ("CONFIRMED" or "SAFE"),
        `filePath`, `lineNumber`, `category`, `explanation`, and `proofTrace`.
        """)
    @UserMessage("{{investigationBrief}}")
    String traceVulnerability(@V("investigationBrief") String investigationBrief);
}