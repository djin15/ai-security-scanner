package org.example.aisecurityscanner.service;

import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;
import org.example.aisecurityscanner.agent.TaintTracerSubAgent;

public class SubAgentToolBridge {

    private final ChatLanguageModel chatModel;
    private final WorkspaceTools workspaceTools;

    public SubAgentToolBridge(ChatLanguageModel chatModel, WorkspaceTools workspaceTools) {
        this.chatModel = chatModel;
        this.workspaceTools = workspaceTools;
    }

    @Tool("""
        Spawns an isolated Taint-Tracer Sub-Agent with its own clean context window.
        Pass the target file, line number, and specific security hypothesis to investigate.
        """)
    public String spawnTaintSubAgent(
            @P("Target file path") String filePath,
            @P("Specific vulnerability hypothesis to trace") String hypothesis) {

        // Fresh memory per sub-agent prevents context rot in the supervisor
        TaintTracerSubAgent subAgent = AiServices.builder(TaintTracerSubAgent.class)
                .chatLanguageModel(chatModel)
                .chatMemory(MessageWindowChatMemory.withMaxMessages(16))
                .tools(workspaceTools)
                .build();

        return subAgent.traceVulnerability(
                "Investigate file '" + filePath + "' for: " + hypothesis +
                        ". Start by listing workspace files or reading the target slice."
        );
    }
}