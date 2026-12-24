package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"wiremind/config"
	"wiremind/internal/observability"
)

func TestSubmitJobCreatesSpanAndInjectsQueueTraceContext(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	shutdown, err := observability.InitInMemoryTracing(t.Context(), config.TracingConfig{
		Enabled:     true,
		ServiceName: "wiremind-api-test",
		SampleRatio: 1,
	}, exporter)
	if err != nil {
		t.Fatalf("init tracing: %v", err)
	}
	t.Cleanup(func() {
		_ = shutdown(context.Background())
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	mockQueue := &MockQueue{}
	server := NewServer(&config.Config{}, nil, nil, mockQueue)
	req := httptest.NewRequest("POST", "/api/v1/jobs", strings.NewReader(`{"input_path":"data/capture.pcap"}`))
	req.Header.Set("X-Request-ID", "req-1")
	req.Header.Set("X-Trace-ID", "trace-1")
	w := httptest.NewRecorder()

	server.routes().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
	}
	if len(mockQueue.Published) != 1 {
		t.Fatalf("expected 1 queued job, got %d", len(mockQueue.Published))
	}
	if mockQueue.Published[0].TraceParent == "" {
		t.Fatalf("expected queued job to include traceparent metadata: %+v", mockQueue.Published[0])
	}

	spans := exporter.GetSpans()
	names := map[string]bool{}
	for _, span := range spans {
		names[span.Name] = true
	}
	for _, name := range []string{"submit_job", "redis_publish"} {
		if !names[name] {
			t.Fatalf("expected span %q, got spans %+v", name, names)
		}
	}
}
