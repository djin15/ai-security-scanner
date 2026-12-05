package org.example.aisecurityscanner.observability;

public final class AgentTraceContext {

    private static final ThreadLocal<String> CURRENT_AGENT =
            ThreadLocal.withInitial(() -> "llm.completion");

    private AgentTraceContext() {
    }

    public static String currentAgent() {
        return CURRENT_AGENT.get();
    }

    public static Scope withAgent(String agentName) {
        String previous = CURRENT_AGENT.get();
        CURRENT_AGENT.set(agentName);
        return () -> CURRENT_AGENT.set(previous);
    }

    @FunctionalInterface
    public interface Scope extends AutoCloseable {
        @Override
        void close();
    }
}