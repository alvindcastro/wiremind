package observability

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
)

type recordingSentryTransport struct {
	mu     sync.Mutex
	events []*sentry.Event
}

func (t *recordingSentryTransport) Configure(options sentry.ClientOptions) {}
func (t *recordingSentryTransport) SendEvent(event *sentry.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, event)
}
func (t *recordingSentryTransport) Flush(timeout time.Duration) bool { return true }
func (t *recordingSentryTransport) FlushWithContext(ctx context.Context) bool {
	return true
}
func (t *recordingSentryTransport) Close() {}

func (t *recordingSentryTransport) snapshot() []*sentry.Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*sentry.Event(nil), t.events...)
}

func setupRecordingSentry(t *testing.T) *recordingSentryTransport {
	t.Helper()
	transport := &recordingSentryTransport{}
	if err := sentry.Init(sentry.ClientOptions{
		Dsn:       "https://public@example.com/1",
		Transport: transport,
	}); err != nil {
		t.Fatalf("init sentry: %v", err)
	}
	t.Cleanup(func() {
		sentry.Flush(time.Second)
		sentry.CurrentHub().BindClient(nil)
	})
	return transport
}

func TestCaptureAPIPanicAddsCorrelationAndRedacts(t *testing.T) {
	transport := setupRecordingSentry(t)
	ctx := WithCorrelationIDs(t.Context(), "req-1", "trace-1")
	req := httptestRequest("GET", "/api/v1/jobs?api_key=sk-ant-secret")

	CaptureAPIPanic(ctx, req, "GET /api/v1/jobs", "boom /root/data/private/capture.pcap")
	sentry.Flush(time.Second)

	events := transport.snapshot()
	if len(events) != 1 {
		t.Fatalf("expected 1 sentry event, got %d", len(events))
	}
	event := events[0]
	if event.Tags["request_id"] != "req-1" || event.Tags["trace_id"] != "trace-1" {
		t.Fatalf("expected correlation tags, got %+v", event.Tags)
	}
	if event.Tags["route"] != "GET /api/v1/jobs" || event.Tags["error_class"] != "panic" {
		t.Fatalf("expected route and panic tags, got %+v", event.Tags)
	}
	if len(event.Fingerprint) != 2 || event.Fingerprint[0] != "api_panic" || event.Fingerprint[1] != "GET /api/v1/jobs" {
		t.Fatalf("expected stable api panic fingerprint, got %+v", event.Fingerprint)
	}
	assertSentryEventRedacted(t, event)
}

func TestCaptureWorkerFailureAddsJobContextAndStableFingerprint(t *testing.T) {
	transport := setupRecordingSentry(t)

	CaptureWorkerFailure(WorkerFailureContext{
		JobID:     "job-1",
		RequestID: "req-1",
		TraceID:   "trace-1",
		WorkerID:  "worker-1",
		Stage:     "open_source",
		InputPath: "/root/data/private/capture.pcap",
	}, errors.New("open /root/data/private/capture.pcap: password=hunter2"))
	sentry.Flush(time.Second)

	events := transport.snapshot()
	if len(events) != 1 {
		t.Fatalf("expected 1 sentry event, got %d", len(events))
	}
	event := events[0]
	if event.Tags["job_id"] != "job-1" || event.Tags["worker_id"] != "worker-1" {
		t.Fatalf("expected job and worker tags, got %+v", event.Tags)
	}
	if event.Tags["request_id"] != "req-1" || event.Tags["trace_id"] != "trace-1" {
		t.Fatalf("expected correlation tags, got %+v", event.Tags)
	}
	if event.Tags["stage"] != "open_source" || event.Tags["error_class"] == "" {
		t.Fatalf("expected stage and error class tags, got %+v", event.Tags)
	}
	if len(event.Fingerprint) != 3 || event.Fingerprint[0] != "worker_job_failure" || event.Fingerprint[1] != "open_source" {
		t.Fatalf("expected stable worker failure fingerprint, got %+v", event.Fingerprint)
	}
	assertSentryEventRedacted(t, event)
}

func assertSentryEventRedacted(t *testing.T, event *sentry.Event) {
	t.Helper()
	rendered := event.Message + strings.Join(event.Fingerprint, " ")
	for _, ctx := range event.Contexts {
		for _, value := range ctx {
			rendered += " " + strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(toString(value), "\n", " "), "\t", " "))
		}
	}
	for _, forbidden := range []string{
		"/root/data/private",
		"sk-ant-secret",
		"hunter2",
	} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("expected sentry event to redact %q, got message=%q contexts=%+v", forbidden, event.Message, event.Contexts)
		}
	}
}

func toString(v any) string {
	return fmt.Sprint(v)
}

func httptestRequest(method, target string) *http.Request {
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		panic(err)
	}
	return req
}
