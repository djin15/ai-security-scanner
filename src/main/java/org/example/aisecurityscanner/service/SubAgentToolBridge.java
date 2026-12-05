package org.example.aisecurityscanner.service;

import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Scope;
import org.example.aisecurityscanner.agent.TaintTracerSubAgent;
import org.example.aisecurityscanner.observability.AgentTraceContext;

public class SubAgentToolBridge {

    private final ChatLanguageModel chatModel;
    private final WorkspaceTools workspaceTools;
    private final Tracer tracer;

    public SubAgentToolBridge(ChatLanguageModel chatModel, WorkspaceTools workspaceTools) {
        this(chatModel, workspaceTools, GlobalOpenTelemetry.getTracer("ai-security-scanner"));
    }

    public SubAgentToolBridge(ChatLanguageModel chatModel, WorkspaceTools workspaceTools, Tracer tracer) {
        this.chatModel = chatModel;
        this.workspaceTools = workspaceTools;
        this.tracer = tracer;
    }

    @Tool("""
        Spawns an isolated Taint-Tracer Sub-Agent with its own clean context window.
        Pass the target file, line number, and specific security hypothesis to investigate.
        """)
    public String spawnTaintSubAgent(
            @P("Target file path") String filePath,
            @P("Specific vulnerability hypothesis to trace") String hypothesis) {

        String prompt = "Investigate file '" + filePath + "' for: " + hypothesis +
                ". Start by listing workspace files or reading the target slice.";

        String parentAgent = AgentTraceContext.currentAgent();
        String taskSuffix = parentAgent.startsWith("supervisor:")
                ? parentAgent.substring("supervisor:".length())
                : "unknown";
        String subAgentName = "taint-tracer:" + taskSuffix;

        Span subAgentSpan = tracer.spanBuilder("subagent." + subAgentName)
                .setAttribute("subagent.target_file", filePath != null ? filePath : "unknown")
                .setAttribute("langfuse.observation.type", "agent")
                .setAttribute("langfuse.observation.input", prompt)
                .startSpan();

        try (Scope ignored = subAgentSpan.makeCurrent();
             var agentScope = AgentTraceContext.withAgent(subAgentName)) {
            // Fresh memory per sub-agent prevents context rot in the supervisor
            TaintTracerSubAgent subAgent = AiServices.builder(TaintTracerSubAgent.class)
                    .chatLanguageModel(chatModel)
                    .chatMemory(MessageWindowChatMemory.withMaxMessages(16))
                    .tools(workspaceTools)
                    .build();

            String result = subAgent.traceVulnerability(prompt);
            if (result != null) {
                subAgentSpan.setAttribute("langfuse.observation.output", result);
            }
            return result;
        } catch (Exception e) {
            subAgentSpan.recordException(e);
            subAgentSpan.setStatus(StatusCode.ERROR, e.getMessage());
            throw e;
        } finally {
            subAgentSpan.end();
        }
    }
}