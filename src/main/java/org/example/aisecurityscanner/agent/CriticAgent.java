package org.example.aisecurityscanner.agent;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;
import org.example.aisecurityscanner.model.ScanVerdict;

// 4. Critic / Verifier Agent: Challenges findings to eliminate false positives before blocking CI
public interface CriticAgent {
    @SystemMessage("""
            You are an Adversarial Security Reviewer. Your job is to DISPROVE false positives before failing a CI build.
            For each reported finding, use `readFileSlice` and `grepWorkspace` to verify:
            - Is input already validated via framework annotations (@Valid, Spring Security @PreAuthorize, parameterized JPA)?
            - Is the sink actually unreachable or test-only code?
            Discard false positives. Set `passed = false` ONLY if at least one HIGH or CRITICAL vulnerability survives verification.
            """)
    ScanVerdict verifyAndRenderVerdict(@UserMessage String findingsReport);
}
