package org.example.aisecurityscanner.config;

import dev.langchain4j.model.chat.listener.*;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import org.example.aisecurityscanner.observability.AgentTraceContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Configuration
public class LangfuseObservabilityConfig {

    @Bean
    public ChatModelListener langfuseChatModelListener(Tracer tracer) {
        Map<Object, Span> activeSpans = new ConcurrentHashMap<>();
        return new ChatModelListener() {
            @Override
            public void onRequest(ChatModelRequestContext ctx) {
                String modelName = ctx.request().model() != null
                        ? ctx.request().model()
                        : "deepseek-flash";

                String agentName = AgentTraceContext.currentAgent();

                Span span = tracer.spanBuilder(agentName)
                        .setParent(Context.current())
                        .setSpanKind(SpanKind.CLIENT)
                        .setAttribute("langfuse.observation.type", "generation")
                        .setAttribute("langfuse.observation.name", agentName)
                        .setAttribute("gen_ai.request.model", modelName)
                        .setAttribute("agent.name", agentName)
                        .setAttribute("langfuse.observation.input", ctx.request().messages().toString())
                        .startSpan();
                activeSpans.put(ctx.attributes(), span);
            }

            @Override
            public void onResponse(ChatModelResponseContext ctx) {
                Span span = activeSpans.remove(ctx.attributes());
                if (span == null) return;

                if (ctx.response().aiMessage() != null) {
                    span.setAttribute("langfuse.observation.output", ctx.response().aiMessage().toString());
                }
                if (ctx.response().tokenUsage() != null) {
                    span.setAttribute("gen_ai.usage.input_tokens", ctx.response().tokenUsage().inputTokenCount());
                    span.setAttribute("gen_ai.usage.output_tokens", ctx.response().tokenUsage().outputTokenCount());
                }
                span.end();
            }

            @Override
            public void onError(ChatModelErrorContext ctx) {
                Span span = activeSpans.remove(ctx.attributes());
                if (span == null) return;

                span.recordException(ctx.error());
                span.setStatus(StatusCode.ERROR, ctx.error().getMessage());
                span.end();
            }
        };
    }
}