package org.example.aisecurityscanner.model;

import org.bsc.langgraph4j.state.AgentState;
import org.bsc.langgraph4j.state.Channel;
import org.bsc.langgraph4j.state.Channels;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public class AuditState extends AgentState {

    // Only rawFindings should append across supervisor iterations.
    // All other keys (including "tasks") use default overwrite semantics.
    public static final Map<String, Channel<?>> SCHEMA = Map.of(
            "rawFindings", Channels.appender(ArrayList::new)
    );

    public AuditState(Map<String, Object> initData) {
        super(initData);
    }

    public String owner() {
        return this.<String>value("owner").orElse("");
    }

    public String repo() {
        return this.<String>value("repo").orElse("");
    }

    public String commitSha() {
        return this.<String>value("commitSha").orElse("");
    }

    public String commitDiff() {
        return this.<String>value("commitDiff").orElse("");
    }

    public Map<String, String> workspaceFiles() {
        return (Map<String, String>) this.value("workspaceFiles").orElse(Map.of());
    }

    public List<AuditTask> tasks() {
        return this.<List<AuditTask>>value("tasks").orElse(List.of());
    }

    public List<VulnerabilityFinding> rawFindings() {
        return this.<List<VulnerabilityFinding>>value("rawFindings").orElse(List.of());
    }

    public int iteration() {
        return this.<Integer>value("iteration").orElse(0);
    }

    public Optional<ScanVerdict> finalVerdict() {
        return value("finalVerdict");
    }
}