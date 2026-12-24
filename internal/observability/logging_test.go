package observability

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestJSONLogHandlerRedactsPathsAndSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(NewLogHandler(&buf, "json", slog.LevelInfo))

	logger.Error("worker job failed",
		"request_id", "req-1",
		"trace_id", "trace-1",
		"job_id", "job-1",
		"worker_id", "worker-1",
		"stage", "open_source",
		"input_path", "/root/data/customer-secret/capture.pcap",
		"api_key", "sk-ant-very-secret",
		"err", errors.New("open /root/data/customer-secret/capture.pcap: token=top-secret"),
	)

	line := buf.String()
	if !json.Valid([]byte(line)) {
		t.Fatalf("expected JSON log line, got %q", line)
	}
	for _, required := range []string{
		`"request_id":"req-1"`,
		`"trace_id":"trace-1"`,
		`"job_id":"job-1"`,
		`"worker_id":"worker-1"`,
		`"stage":"open_source"`,
		`"input_path":"capture.pcap"`,
		`"api_key":"[redacted]"`,
	} {
		if !strings.Contains(line, required) {
			t.Fatalf("expected log line to contain %s, got %s", required, line)
		}
	}
	for _, forbidden := range []string{
		"/root/data/customer-secret",
		"sk-ant-very-secret",
		"top-secret",
	} {
		if strings.Contains(line, forbidden) {
			t.Fatalf("expected log line to redact %q, got %s", forbidden, line)
		}
	}
}

func TestCorrelationContextValues(t *testing.T) {
	ctx := WithCorrelationIDs(t.Context(), "req-1", "trace-1")

	if got := RequestID(ctx); got != "req-1" {
		t.Fatalf("expected request id req-1, got %q", got)
	}
	if got := TraceID(ctx); got != "trace-1" {
		t.Fatalf("expected trace id trace-1, got %q", got)
	}
}
