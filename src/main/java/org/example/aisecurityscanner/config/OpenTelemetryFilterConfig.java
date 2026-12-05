package org.example.aisecurityscanner.config;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.trace.data.LinkData;
import io.opentelemetry.sdk.trace.samplers.Sampler;
import io.opentelemetry.sdk.trace.samplers.SamplingResult;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;

@Configuration
public class OpenTelemetryFilterConfig {

    private static final AttributeKey<String> HTTP_URL = AttributeKey.stringKey("http.url");
    private static final AttributeKey<String> URL_PATH = AttributeKey.stringKey("url.path");
    private static final AttributeKey<String> URI_ATTR = AttributeKey.stringKey("uri");

    @Bean
    public Sampler securityScannerOnlySampler() {
        return new Sampler() {
            @Override
            public SamplingResult shouldSample(
                    Context parentContext,
                    String traceId,
                    String name,
                    SpanKind spanKind,
                    Attributes attributes,
                    List<LinkData> parentLinks) {

                if (spanKind == SpanKind.SERVER) {
                    // 1. Drop unmatched wildcard 404 routes immediately
                    if (name != null && name.endsWith("/**")) {
                        return SamplingResult.drop();
                    }

                    // 2. Check Spring Boot 4's http.url / url.path / uri attributes
                    String path = attributes.get(HTTP_URL);
                    if (path == null) path = attributes.get(URL_PATH);
                    if (path == null) path = attributes.get(URI_ATTR);

                    if (path != null && !path.startsWith("/api/v1/security")) {
                        return SamplingResult.drop();
                    }
                }
                return SamplingResult.recordAndSample();
            }

            @Override
            public String getDescription() {
                return "SecurityScannerOnlySampler";
            }
        };
    }
}