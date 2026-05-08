package observability

import (
	"context"
	"errors"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"wiremind/config"
)

func TestInMemoryTracingRecordsSpanAttributesAndErrors(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	shutdown, err := InitInMemoryTracing(t.Context(), config.TracingConfig{
		Enabled:     true,
		ServiceName: "wiremind-test",
		SampleRatio: 1,
	}, exporter)
	if err != nil {
		t.Fatalf("init in-memory tracing: %v", err)
	}
	t.Cleanup(func() {
		_ = shutdown(context.Background())
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	ctx, span := StartSpan(t.Context(), "submit_job", attribute.String("job.id", "job-1"))
	RecordSpanError(span, errors.New("boom"))
	span.End()
	_ = ctx

	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name != "submit_job" {
		t.Fatalf("expected submit_job span, got %q", spans[0].Name)
	}
	if spans[0].Attributes[0].Key != "job.id" || spans[0].Attributes[0].Value.AsString() != "job-1" {
		t.Fatalf("expected job.id attribute, got %+v", spans[0].Attributes)
	}
	if spans[0].Status.Code != codes.Error {
		t.Fatalf("expected error span status, got %+v", spans[0].Status)
	}
}
