package org.example.aisecurityscanner.config;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;
import org.bsc.langgraph4j.CompiledGraph;
import org.bsc.langgraph4j.GraphStateException;
import org.bsc.langgraph4j.StateGraph;
import org.example.aisecurityscanner.agent.CriticAgent;
import org.example.aisecurityscanner.agent.PlannerAgent;
import org.example.aisecurityscanner.agent.SupervisorAgent;
import org.example.aisecurityscanner.model.*;
import org.example.aisecurityscanner.service.SubAgentToolBridge;
import org.example.aisecurityscanner.service.WorkspaceService;
import org.example.aisecurityscanner.service.WorkspaceTools;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.bsc.langgraph4j.StateGraph.END;
import static org.bsc.langgraph4j.StateGraph.START;
import static org.bsc.langgraph4j.action.AsyncEdgeAction.edge_async;
import static org.bsc.langgraph4j.action.AsyncNodeAction.node_async;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Configuration
public class DeepSecurityGraphConfig {

    private static final int MAX_INVESTIGATION_ITERATIONS = 8;

    @Bean
    public CompiledGraph<AuditState> securityAuditGraph(
            ChatLanguageModel chatModel,
            WorkspaceService workspaceService) throws GraphStateException {

        PlannerAgent planner = AiServices.create(PlannerAgent.class, chatModel);

        StateGraph<AuditState> graph = new StateGraph<>(AuditState.SCHEMA, AuditState::new)

                // NODE 1: Deterministic Workspace Ingestion
                .addNode("ingest_workspace", node_async(workspaceService::hydrateWorkspace))

                // NODE 2: Explicit Plan Generation
                .addNode("planner", node_async(state -> {
                    if (state.commitDiff().isBlank()) {
                        return Map.of("tasks", List.of());
                    }
                    AuditPlanOutput plan = planner.createPlan(state.commitDiff());
                    return Map.of("tasks", plan.tasks() != null ? plan.tasks() : List.of());
                }))

                // NODE 3: Supervisor Executes Next Pending Task via Sub-Agent Delegation
                .addNode("supervisor_step", node_async(state -> {
                    Optional<AuditTask> nextTaskOpt = state.tasks().stream()
                            .filter(t -> "PENDING".equals(t.status()))
                            .findFirst();

                    if (nextTaskOpt.isEmpty()) {
                        return Map.of("iteration", state.iteration() + 1);
                    }

                    AuditTask currentTask = nextTaskOpt.get();
                    WorkspaceTools wsTools = new WorkspaceTools(state, workspaceService);
                    SubAgentToolBridge subAgentBridge = new SubAgentToolBridge(chatModel, wsTools);

                    SupervisorAgent supervisor = AiServices.builder(SupervisorAgent.class)
                            .chatLanguageModel(chatModel)
                            .tools(subAgentBridge)
                            .build();

                    TaskInvestigationResult result = supervisor.investigateTask(
                            "Execute AuditTask [" + currentTask.id() + "] on '" + currentTask.targetFile() +
                                    "': " + currentTask.riskHypothesis()
                    );

                    // Mark task DONE in updated list
                    List<AuditTask> updatedTasks = state.tasks().stream()
                            .map(t -> t.id().equals(currentTask.id())
                                    ? new AuditTask(t.id(), t.targetFile(), t.riskHypothesis(), "DONE")
                                    : t)
                            .toList();

                    Map<String, Object> updates = new HashMap<>();
                    updates.put("tasks", updatedTasks);
                    updates.put("iteration", state.iteration() + 1);
                    if (result != null && result.vulnerable() && result.finding() != null) {
                        updates.put("rawFindings", List.of(result.finding()));
                    }
                    return updates;
                }))

                // NODE 4: Adversarial Critic Verifies Raw Findings & Emits Final CI Verdict
                .addNode("critic_verifier", node_async(state -> {
                    if (state.rawFindings().isEmpty()) {
                        return Map.of("finalVerdict", new ScanVerdict(
                                true,
                                "Deep audit completed across " + state.tasks().size() + " planned checks. No vulnerabilities found.",
                                List.of()
                        ));
                    }

                    WorkspaceTools wsTools = new WorkspaceTools(state, workspaceService);
                    CriticAgent critic = AiServices.builder(CriticAgent.class)
                            .chatLanguageModel(chatModel)
                            .tools(wsTools)
                            .build();

                    ScanVerdict verdict = critic.verifyAndRenderVerdict(
                            "Verify these candidate findings for repo " + state.repo() + ":\n" + state.rawFindings()
                    );
                    return Map.of("finalVerdict", verdict);
                }))

                // EDGES & ROUTING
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
}