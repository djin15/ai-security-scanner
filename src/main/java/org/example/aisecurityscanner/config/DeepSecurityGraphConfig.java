package org.example.aisecurityscanner.config;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.model.chat.listener.ChatModelListener;
import dev.langchain4j.model.openai.OpenAiChatModel;
import dev.langchain4j.service.AiServices;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import org.bsc.langgraph4j.CompiledGraph;
import org.bsc.langgraph4j.GraphStateException;
import org.bsc.langgraph4j.RunnableConfig;
import org.bsc.langgraph4j.StateGraph;
import org.bsc.langgraph4j.action.AsyncNodeActionWithConfig;
import org.bsc.langgraph4j.action.NodeAction;
import org.example.aisecurityscanner.agent.CriticAgent;
import org.example.aisecurityscanner.agent.PlannerAgent;
import org.example.aisecurityscanner.agent.SupervisorAgent;
import org.example.aisecurityscanner.model.*;
import org.example.aisecurityscanner.observability.AgentTraceContext;
import org.example.aisecurityscanner.service.SubAgentToolBridge;
import org.example.aisecurityscanner.service.WorkspaceService;
import org.example.aisecurityscanner.service.WorkspaceTools;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;

import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.bsc.langgraph4j.StateGraph.END;
import static org.bsc.langgraph4j.StateGraph.START;
import static org.bsc.langgraph4j.action.AsyncEdgeAction.edge_async;

@Configuration
public class DeepSecurityGraphConfig {

    private static final int MAX_INVESTIGATION_ITERATIONS = 8;

    private record TaskFinding(String taskId, VulnerabilityFinding finding) {}

    @Bean
    @Primary
    public ChatLanguageModel chatLanguageModel(
            @Value("${langchain4j.open-ai.chat-model.base-url}") String baseUrl,
            @Value("${langchain4j.open-ai.chat-model.api-key}") String apiKey,
            @Value("${langchain4j.open-ai.chat-model.model-name}") String modelName,
            ChatModelListener langfuseChatModelListener) {

        return OpenAiChatModel.builder()
                .baseUrl(baseUrl)
                .apiKey(apiKey)
                .modelName(modelName)
                .temperature(0.0)
                .maxTokens(16384)
                .timeout(Duration.ofSeconds(120))
                .listeners(List.of(langfuseChatModelListener))
                .build();
    }

    @Bean
    public CompiledGraph<AuditState> securityAuditGraph(
            ChatLanguageModel chatModel,
            WorkspaceService workspaceService,
            Tracer tracer) throws GraphStateException {

        PlannerAgent planner = AiServices.create(PlannerAgent.class, chatModel);

        StateGraph<AuditState> graph = new StateGraph<>(AuditState.SCHEMA, AuditState::new)
                .addNode("ingest_workspace", tracedNode(tracer, "ingest_workspace", workspaceService::hydrateWorkspace))
                .addNode("planner", tracedNode(tracer, "planner", state -> runPlannerNode(state, planner)))
                .addNode("supervisor_step", tracedNode(tracer, "supervisor_step", state -> runSupervisorNode(state, chatModel, workspaceService, tracer)))
                .addNode("critic_verifier", tracedNode(tracer, "critic_verifier", state -> runCriticNode(state, chatModel, workspaceService, tracer)))

                .addEdge(START, "ingest_workspace")
                .addEdge("ingest_workspace", "planner")
                .addConditionalEdges("planner",
                        edge_async(state -> state.tasks().isEmpty() ? "skip_to_verdict" : "investigate"),
                        Map.of(
                                "skip_to_verdict", "critic_verifier",
                                "investigate", "supervisor_step"
                        ))
                .addConditionalEdges("supervisor_step",
                        edge_async(state -> {
                            boolean hasPending = state.tasks().stream().anyMatch(t -> "PENDING".equals(t.status()));
                            boolean withinBudget = state.iteration() < MAX_INVESTIGATION_ITERATIONS;
                            return (hasPending && withinBudget) ? "next_task" : "verify";
                        }),
                        Map.of(
                                "next_task", "supervisor_step",
                                "verify", "critic_verifier"
                        ))
                .addEdge("critic_verifier", END);

        return graph.compile();
    }

    private Map<String, Object> runPlannerNode(AuditState state, PlannerAgent planner) {
        if (state.commitDiff().isBlank()) {
            return Map.of("tasks", List.of());
        }
        try (var agentScope = AgentTraceContext.withAgent("planner")) {
            AuditPlanOutput plan = planner.createPlan(state.commitDiff());
            List<AuditTask> rawTasks = (plan != null && plan.tasks() != null) ? plan.tasks() : List.of();

            List<AuditTask> normalizedTasks = IntStream.range(0, rawTasks.size())
                    .mapToObj(i -> {
                        AuditTask t = rawTasks.get(i);
                        return new AuditTask(
                                normalizeTaskId(t.id(), i + 1),
                                t.targetFile(),
                                t.riskHypothesis(),
                                "PENDING"
                        );
                    })
                    .toList();

            return Map.of("tasks", normalizedTasks);
        } catch (Exception e) {
            Span.current().recordException(e);
            Span.current().setStatus(StatusCode.ERROR, "Planner output fallback: " + e.getMessage());
            return Map.of("tasks", List.of());
        }
    }

    private Map<String, Object> runSupervisorNode(
            AuditState state,
            ChatLanguageModel chatModel,
            WorkspaceService workspaceService,
            Tracer tracer) {

        List<AuditTask> pendingTasks = state.tasks().stream()
                .filter(t -> "PENDING".equals(t.status()))
                .toList();

        if (pendingTasks.isEmpty()) {
            return Map.of("iteration", state.iteration() + 1);
        }

        Context otelContext = Context.current();
        WorkspaceTools wsTools = new WorkspaceTools(state, workspaceService);

        List<CompletableFuture<List<TaskFinding>>> futures = pendingTasks.stream()
                .limit(MAX_INVESTIGATION_ITERATIONS)
                .map(task -> CompletableFuture.<List<TaskFinding>>supplyAsync(() -> {
                    String taskId = task.id();
                    try (Scope ignored = otelContext.makeCurrent();
                         var agentScope = AgentTraceContext.withAgent("supervisor:" + taskId)) {
                        Span taskSpan = tracer.spanBuilder("audit." + taskId)
                                .setParent(otelContext)
                                .setAttribute("audit.task.file", task.targetFile())
                                .startSpan();
                        try (Scope taskScope = taskSpan.makeCurrent()) {
                            SubAgentToolBridge subAgentBridge = new SubAgentToolBridge(chatModel, wsTools, tracer);
                            SupervisorAgent supervisor = AiServices.builder(SupervisorAgent.class)
                                    .chatLanguageModel(chatModel)
                                    .tools(subAgentBridge)
                                    .build();

                            TaskInvestigationResult res = supervisor.investigateTask(
                                    "Execute AuditTask [" + taskId + "] on '" + task.targetFile() +
                                            "': " + task.riskHypothesis()
                            );
                            if (res == null || !res.vulnerable() || res.findings() == null) {
                                return List.<TaskFinding>of();
                            }
                            return res.findings().stream()
                                    .filter(Objects::nonNull)
                                    .map(f -> new TaskFinding(taskId, f))
                                    .toList();
                        } finally {
                            taskSpan.end();
                        }
                    }
                }))
                .toList();

        List<VulnerabilityFinding> findings = futures.stream()
                .map(CompletableFuture::join)
                .flatMap(List::stream)
                .map(TaskFinding::finding)
                .toList();

        List<AuditTask> completedTasks = state.tasks().stream()
                .map(t -> new AuditTask(t.id(), t.targetFile(), t.riskHypothesis(), "DONE"))
                .toList();

        Map<String, Object> updates = new HashMap<>();
        updates.put("tasks", completedTasks);
        updates.put("iteration", state.iteration() + 1);
        if (!findings.isEmpty()) {
            updates.put("rawFindings", findings);
        }
        return updates;
    }

    private Map<String, Object> runCriticNode(
            AuditState state,
            ChatLanguageModel chatModel,
            WorkspaceService workspaceService,
            Tracer tracer) {

        List<VulnerabilityFinding> rawFindings = state.rawFindings();
        if (rawFindings.isEmpty()) {
            return Map.of("finalVerdict", new ScanVerdict(
                    true,
                    "Deep audit completed across " + state.tasks().size() + " planned checks. No vulnerabilities found.",
                    List.of()
            ));
        }

        Context otelContext = Context.current();
        WorkspaceTools wsTools = new WorkspaceTools(state, workspaceService);

        List<CompletableFuture<List<VulnerabilityFinding>>> criticFutures = IntStream.range(0, rawFindings.size())
                .mapToObj(i -> {
                    VulnerabilityFinding candidate = rawFindings.get(i);
                    String taskId = resolveTaskIdForFinding(state.tasks(), candidate, i + 1);
                    return CompletableFuture.<List<VulnerabilityFinding>>supplyAsync(() -> {
                        try (Scope ignored = otelContext.makeCurrent();
                             var agentScope = AgentTraceContext.withAgent("critic:" + taskId)) {
                            Span verifySpan = tracer.spanBuilder("verify." + taskId)
                                    .setParent(otelContext)
                                    .startSpan();
                            try (Scope verifyScope = verifySpan.makeCurrent()) {
                                CriticAgent critic = AiServices.builder(CriticAgent.class)
                                        .chatLanguageModel(chatModel)
                                        .tools(wsTools)
                                        .build();

                                ScanVerdict verdict = critic.verifyAndRenderVerdict(
                                        "Verify this candidate finding for repo " + state.repo() + ":\n" + candidate
                                );
                                List<VulnerabilityFinding> verified = (verdict != null && verdict.findings() != null)
                                        ? verdict.findings()
                                        : List.of();
                                return verified.stream()
                                        .filter(DeepSecurityGraphConfig::isBlockingSeverity)
                                        .toList();
                            } finally {
                                verifySpan.end();
                            }
                        } catch (Exception e) {
                            Span.current().recordException(e);
                            Span.current().setStatus(StatusCode.ERROR, "Critic JSON parse fallback: " + e.getMessage());
                            return isBlockingSeverity(candidate)
                                    ? List.of(candidate)
                                    : List.<VulnerabilityFinding>of();
                        }
                    });
                })
                .toList();

        List<VulnerabilityFinding> surviving = criticFutures.stream()
                .map(CompletableFuture::join)
                .flatMap(List::stream)
                .collect(Collectors.toMap(
                        f -> f.filePath() + ":" + f.lineNumber(),
                        f -> f,
                        (first, second) -> first,
                        LinkedHashMap::new
                ))
                .values()
                .stream()
                .toList();

        boolean passed = surviving.isEmpty();
        String summary = passed
                ? "Deep audit verified " + rawFindings.size() + " candidate(s): no confirmed HIGH or CRITICAL vulnerabilities."
                : surviving.size() + " confirmed HIGH/CRITICAL vulnerability(ies) found.";

        return Map.of("finalVerdict", new ScanVerdict(passed, summary, surviving));
    }

    private static String resolveTaskIdForFinding(
            List<AuditTask> tasks,
            VulnerabilityFinding finding,
            int fallbackIndex) {
        if (finding != null && finding.filePath() != null) {
            return tasks.stream()
                    .filter(t -> finding.filePath().equals(t.targetFile()))
                    .map(AuditTask::id)
                    .findFirst()
                    .orElse("task-" + fallbackIndex);
        }
        return "task-" + fallbackIndex;
    }

    private static String normalizeTaskId(String rawId, int fallbackIndex) {
        if (rawId == null || rawId.isBlank()) {
            return "task-" + fallbackIndex;
        }
        String digits = rawId.replaceAll("\\D+", "");
        return digits.isEmpty() ? "task-" + fallbackIndex : "task-" + digits;
    }

    private static boolean isBlockingSeverity(VulnerabilityFinding finding) {
        if (finding == null || finding.severity() == null) {
            return false;
        }
        return finding.severity().equalsIgnoreCase("HIGH")
                || finding.severity().equalsIgnoreCase("CRITICAL");
    }

    private <T extends org.bsc.langgraph4j.state.AgentState> AsyncNodeActionWithConfig<T> tracedNode(
            Tracer tracer,
            String nodeName,
            NodeAction<T> action) {
        return (state, config) -> {
            Context parentContext = config.metadata("otel.context")
                    .filter(Context.class::isInstance)
                    .map(Context.class::cast)
                    .orElseGet(Context::current);

            return CompletableFuture.supplyAsync(() -> {
                try (Scope ignored = parentContext.makeCurrent()) {
                    Span nodeSpan = tracer.spanBuilder("graph.node." + nodeName)
                            .setParent(parentContext)
                            .startSpan();
                    try (Scope nodeScope = nodeSpan.makeCurrent()) {
                        return action.apply(state);
                    } catch (Exception e) {
                        nodeSpan.recordException(e);
                        nodeSpan.setStatus(StatusCode.ERROR, e.getMessage());
                        throw new RuntimeException(e);
                    } finally {
                        nodeSpan.end();
                    }
                }
            });
        };
    }
}