package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/glebarez/sqlite"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"wiremind/config"
	"wiremind/docs"
	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/queue"
	"wiremind/internal/store"
)

func setupTestStore(t *testing.T) *store.PostgresStore {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("Failed to connect to test db: %v", err)
	}
	return store.NewTestStore(db)
}

type fakeIOCUpdater struct {
	matches []models.IOCEntry
}

func (f *fakeIOCUpdater) AddIOCMatch(indicator string, source string, iocType models.IOCType, severity models.IOCSeverity) {
	f.matches = append(f.matches, models.IOCEntry{
		Indicator: indicator,
		Source:    source,
		Type:      iocType,
		Severity:  severity,
	})
}

func TestServerConfigAndIOC(t *testing.T) {
	st := setupTestStore(t)
	updater := &fakeIOCUpdater{}
	server := NewServer(&config.Config{}, updater, st, nil)

	t.Run("POST /api/v1/config/ioc", func(t *testing.T) {
		body := `{"indicator": "evil.com", "type": "domain"}`
		req := httptest.NewRequest("POST", "/api/v1/config/ioc", bytes.NewBufferString(body))
		w := httptest.NewRecorder()

		server.handleAddIOC(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}

		var entry models.IOCEntry
		json.NewDecoder(w.Body).Decode(&entry)
		if entry.Indicator != "evil.com" {
			t.Errorf("Expected indicator evil.com, got %s", entry.Indicator)
		}

		// Verify runtime IOC matcher updater was called.
		if len(updater.matches) != 1 {
			t.Fatalf("Expected 1 IOC updater call, got %d", len(updater.matches))
		}
		if updater.matches[0].Indicator != "evil.com" {
			t.Errorf("Expected IOC updater indicator evil.com, got %s", updater.matches[0].Indicator)
		}
	})

	t.Run("GET /api/v1/config/ioc", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/config/ioc", nil)
		w := httptest.NewRecorder()
		server.handleListIOC(w, req)

		var entries []models.IOCEntry
		json.NewDecoder(w.Body).Decode(&entries)
		if len(entries) != 1 {
			t.Errorf("Expected 1 entry, got %d", len(entries))
		}
	})

	t.Run("PATCH /api/v1/config/pipeline", func(t *testing.T) {
		body := `{"key": "test_threshold", "value": "0.5"}`
		req := httptest.NewRequest("PATCH", "/api/v1/config/pipeline", bytes.NewBufferString(body))
		w := httptest.NewRecorder()
		server.handleUpdateConfig(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}
	})

	t.Run("POST /api/v1/capture/start", func(t *testing.T) {
		body := `{"interface": "eth0", "filter": "tcp"}`
		req := httptest.NewRequest("POST", "/api/v1/capture/start", bytes.NewBufferString(body))
		w := httptest.NewRecorder()
		server.handleStartCapture(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}
	})
}

func TestServerFlows(t *testing.T) {
	cfg := &config.Config{ToolServerPort: 8765}
	server := NewServer(cfg, nil, nil, nil)

	mockFlows := []models.EnrichedFlow{
		{FlowID: "flow-1", EntropyScore: 3.14},
		{FlowID: "flow-2", EntropyScore: 1.23},
	}
	server.UpdateResults(models.EnrichedResult{
		Flows: mockFlows,
	})

	t.Run("GET /api/v1/flows", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/flows", nil)
		w := httptest.NewRecorder()

		server.handleFlows(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}

		var flows []models.EnrichedFlow
		if err := json.NewDecoder(w.Body).Decode(&flows); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}

		if len(flows) != 2 {
			t.Errorf("Expected 2 flows, got %d", len(flows))
		}
	})

	t.Run("GET /api/v1/stats", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/stats", nil)
		w := httptest.NewRecorder()

		server.handleStats(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}

		var stats map[string]int
		if err := json.NewDecoder(w.Body).Decode(&stats); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}

		if stats["flows"] != 2 {
			t.Errorf("Expected flow count 2, got %d", stats["flows"])
		}
	})
}

type MockQueue struct {
	Published []queue.Job
	Health    queue.Health
}

func (m *MockQueue) PublishJob(ctx context.Context, job queue.Job) error {
	m.Published = append(m.Published, job)
	return nil
}

func (m *MockQueue) QueueHealth(ctx context.Context, staleAfter time.Duration) (queue.Health, error) {
	return m.Health, nil
}

func TestAPIRequestLogsCorrelationFieldsAndPropagatesQueueContext(t *testing.T) {
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(observability.NewLogHandler(&logs, "json", slog.LevelInfo)))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
	})

	mockQueue := &MockQueue{}
	server := NewServer(&config.Config{OutputDir: "/srv/wiremind/output", JobInputDirs: []string{"/srv/wiremind/data"}}, nil, nil, mockQueue)
	req := httptest.NewRequest("POST", "/api/v1/jobs", strings.NewReader(`{
		"input_path": "/srv/wiremind/data/customer-secret/capture.pcap",
		"output_path": "/srv/wiremind/output/customer-secret"
	}`))
	req.Header.Set("X-Request-ID", "req-1")
	req.Header.Set("X-Trace-ID", "trace-1")
	w := httptest.NewRecorder()

	server.routes().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("X-Request-ID"); got != "req-1" {
		t.Fatalf("expected X-Request-ID response header req-1, got %q", got)
	}
	if got := w.Header().Get("X-Trace-ID"); got != "trace-1" {
		t.Fatalf("expected X-Trace-ID response header trace-1, got %q", got)
	}
	if len(mockQueue.Published) != 1 {
		t.Fatalf("expected 1 published job, got %d", len(mockQueue.Published))
	}
	if mockQueue.Published[0].RequestID != "req-1" || mockQueue.Published[0].TraceID != "trace-1" {
		t.Fatalf("expected queue job to carry correlation IDs, got %+v", mockQueue.Published[0])
	}

	line := logs.String()
	for _, required := range []string{
		`"msg":"http_request"`,
		`"request_id":"req-1"`,
		`"trace_id":"trace-1"`,
		`"method":"POST"`,
		`"route":"POST /api/v1/jobs"`,
		`"status":200`,
		`"stage":"api"`,
		`"latency_ms":`,
	} {
		if !strings.Contains(line, required) {
			t.Fatalf("expected access log to contain %s, got %s", required, line)
		}
	}
	if strings.Contains(line, "/srv/wiremind/data/customer-secret") || strings.Contains(line, "/srv/wiremind/output/customer-secret") {
		t.Fatalf("access log leaked full request paths: %s", line)
	}
}

type recordingAPITransport struct {
	mu     sync.Mutex
	events []*sentry.Event
}

func (t *recordingAPITransport) Configure(options sentry.ClientOptions) {}
func (t *recordingAPITransport) SendEvent(event *sentry.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, event)
}
func (t *recordingAPITransport) Flush(timeout time.Duration) bool { return true }
func (t *recordingAPITransport) FlushWithContext(ctx context.Context) bool {
	return true
}
func (t *recordingAPITransport) Close() {}

func TestAPIRecoveryCapturesPanicWithCorrelation(t *testing.T) {
	transport := &recordingAPITransport{}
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

	mux := http.NewServeMux()
	mux.HandleFunc("GET /panic", func(w http.ResponseWriter, r *http.Request) {
		panic("boom /root/data/private/capture.pcap")
	})
	handler := correlationMiddleware(accessLogMiddleware(recoveryMiddleware(mux)))

	req := httptest.NewRequest("GET", "/panic?api_key=sk-ant-secret", nil)
	req.Header.Set("X-Request-ID", "req-1")
	req.Header.Set("X-Trace-ID", "trace-1")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500, got %d", w.Code)
	}
	sentry.Flush(time.Second)
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.events) != 1 {
		t.Fatalf("expected 1 sentry event, got %d", len(transport.events))
	}
	event := transport.events[0]
	if event.Tags["request_id"] != "req-1" || event.Tags["trace_id"] != "trace-1" {
		t.Fatalf("expected correlation tags, got %+v", event.Tags)
	}
	if event.Tags["route"] != "GET /panic" || event.Tags["error_class"] != "panic" {
		t.Fatalf("expected route and panic tags, got %+v", event.Tags)
	}
	if strings.Contains(event.Message, "/root/data/private") || strings.Contains(event.Message, "sk-ant-secret") {
		t.Fatalf("sentry event leaked sensitive data: %+v", event)
	}
}

func TestObservabilityBaselineRoutesAndResponses(t *testing.T) {
	st := setupTestStore(t)
	server := NewServer(&config.Config{
		ToolServerPort: 8765,
		Postgres: config.PostgresConfig{
			Enabled: true,
		},
		Redis: config.RedisConfig{
			Enabled: true,
		},
	}, nil, st, &MockQueue{
		Health: queue.Health{
			Redis:             queue.ComponentUp,
			ActiveWorkerCount: 1,
		},
	})

	jobID := "00000000-0000-0000-0000-000000000001"
	if err := st.SaveJob(&models.Job{
		ID:        jobID,
		Status:    models.JobCompleted,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("save job: %v", err)
	}

	mux := server.routes()

	t.Run("GET /health returns documented baseline health", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/health", nil)
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("Expected status 200, got %d", w.Code)
		}

		var health healthResponse
		if err := json.NewDecoder(w.Body).Decode(&health); err != nil {
			t.Fatalf("decode health: %v", err)
		}
		if health.Status != ComponentUp {
			t.Fatalf("Expected status up, got %q", health.Status)
		}
		if health.Postgres != ComponentUp {
			t.Fatalf("Expected postgres up, got %q", health.Postgres)
		}
		if health.Redis != ComponentUp {
			t.Fatalf("Expected redis up, got %q", health.Redis)
		}
	})

	t.Run("GET /api/v1/jobs matches Job array contract", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/jobs", nil)
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("Expected status 200, got %d", w.Code)
		}

		var jobs []models.Job
		if err := json.NewDecoder(w.Body).Decode(&jobs); err != nil {
			t.Fatalf("decode jobs: %v", err)
		}
		if len(jobs) != 1 {
			t.Fatalf("Expected 1 job, got %d", len(jobs))
		}
		if jobs[0].ID != jobID || jobs[0].Status != models.JobCompleted {
			t.Fatalf("Unexpected job payload: %+v", jobs[0])
		}
	})

	t.Run("GET /metrics exposes low-cardinality API metrics", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/metrics", nil)
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("Expected status 200, got %d", w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, "wiremind_api_requests_total") {
			t.Fatalf("Expected API request counter in metrics body")
		}
		if strings.Contains(body, "job_id=") {
			t.Fatalf("Metrics must not expose job_id as a Prometheus label")
		}
	})

	t.Run("GET /api/v1/jobs/{id}/stream emits raw Job snapshot SSE data", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/jobs/"+jobID+"/stream", nil)
		w := httptest.NewRecorder()

		done := make(chan struct{})
		go func() {
			mux.ServeHTTP(w, req)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("Timed out waiting for stream to emit completed job")
		}

		if w.Code != http.StatusOK {
			t.Fatalf("Expected status 200, got %d", w.Code)
		}
		if w.Header().Get("Content-Type") != "text/event-stream" {
			t.Fatalf("Expected text/event-stream, got %q", w.Header().Get("Content-Type"))
		}
		body := w.Body.String()
		if !strings.Contains(body, "data: ") {
			t.Fatalf("Expected raw data-only SSE event, got %q", body)
		}
		if strings.Contains(body, "event:") {
			t.Fatalf("Baseline SSE must be data-only raw Job snapshots, got %q", body)
		}
		if !strings.Contains(body, `"id":"`+jobID+`"`) || !strings.Contains(body, `"status":"completed"`) {
			t.Fatalf("Expected completed Job JSON in SSE body, got %q", body)
		}
	})
}

func TestServerDeliveryObservabilityContract(t *testing.T) {
	st := setupTestStore(t)
	jobID := "00000000-0000-0000-0000-000000000077"
	if err := st.SaveJob(&models.Job{
		ID:        jobID,
		Status:    models.JobCompleted,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("save job: %v", err)
	}

	server := NewServer(&config.Config{}, nil, st, nil)
	mux := server.routes()

	t.Run("PATCH delivery state stores HITL state without changing parse job status", func(t *testing.T) {
		body := `{
			"status": "pending_hitl",
			"workflow_run_id": "n8n-run-77",
			"retry_count": 1,
			"last_error": "missing_artifact",
			"artifact_paths": ["output/job-77/report.md", "output/job-77/findings.json"]
		}`
		req := httptest.NewRequest("PATCH", "/api/v1/jobs/"+jobID+"/delivery", strings.NewReader(body))
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
		}
		var state models.DeliveryState
		if err := json.NewDecoder(w.Body).Decode(&state); err != nil {
			t.Fatalf("decode delivery state: %v", err)
		}
		if state.JobID != jobID || state.Status != models.DeliveryStatusPendingHITL || state.WorkflowRunID != "n8n-run-77" {
			t.Fatalf("unexpected delivery state: %+v", state)
		}
		if len(state.ArtifactPaths) != 2 {
			t.Fatalf("expected artifact paths in delivery state, got %+v", state.ArtifactPaths)
		}
		job, err := st.GetJob(jobID)
		if err != nil {
			t.Fatalf("get job: %v", err)
		}
		if job.Status != models.JobCompleted {
			t.Fatalf("delivery HITL state must not become a Job.status, got %+v", job)
		}
	})

	t.Run("POST delivery attempt records workflow run and connector failure", func(t *testing.T) {
		body := `{
			"channel": "slack",
			"status": "failure",
			"workflow_run_id": "n8n-run-77",
			"artifact_path": "output/job-77/report.md",
			"error": "connector_timeout",
			"duration_ms": 1200,
			"attempted_at": "2026-05-08T10:00:00Z"
		}`
		req := httptest.NewRequest("POST", "/api/v1/jobs/"+jobID+"/delivery/attempts", strings.NewReader(body))
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
		}
		var attempt models.DeliveryAttempt
		if err := json.NewDecoder(w.Body).Decode(&attempt); err != nil {
			t.Fatalf("decode delivery attempt: %v", err)
		}
		if attempt.JobID != jobID || attempt.Channel != models.DeliveryChannelSlack || attempt.Status != models.DeliveryAttemptFailure {
			t.Fatalf("unexpected delivery attempt: %+v", attempt)
		}
	})

	t.Run("GET delivery summary returns state and attempts", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/jobs/"+jobID+"/delivery", nil)
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
		}
		var summary models.DeliverySummary
		if err := json.NewDecoder(w.Body).Decode(&summary); err != nil {
			t.Fatalf("decode delivery summary: %v", err)
		}
		if summary.JobID != jobID || summary.State == nil || summary.State.Status != models.DeliveryStatusPendingHITL {
			t.Fatalf("unexpected delivery summary state: %+v", summary)
		}
		if len(summary.Attempts) != 1 || summary.Attempts[0].WorkflowRunID != "n8n-run-77" {
			t.Fatalf("unexpected delivery summary attempts: %+v", summary.Attempts)
		}
	})

	t.Run("mocked workflow dry run records retry and dry-run paths", func(t *testing.T) {
		for _, body := range []string{
			`{"channel":"email","status":"retry_scheduled","workflow_run_id":"n8n-run-77","error":"rate_limited","duration_ms":200}`,
			`{"channel":"jira","status":"dry_run","workflow_run_id":"n8n-run-77","duration_ms":50}`,
		} {
			req := httptest.NewRequest("POST", "/api/v1/jobs/"+jobID+"/delivery/attempts", strings.NewReader(body))
			w := httptest.NewRecorder()

			mux.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
			}
		}
	})

	t.Run("rejected HITL decision stays separate from Job.status", func(t *testing.T) {
		req := httptest.NewRequest("PATCH", "/api/v1/jobs/"+jobID+"/delivery", strings.NewReader(`{"status":"rejected","workflow_run_id":"n8n-run-77"}`))
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
		}
		job, err := st.GetJob(jobID)
		if err != nil {
			t.Fatalf("get job: %v", err)
		}
		if job.Status != models.JobCompleted {
			t.Fatalf("analyst rejection must not mutate parse job status, got %+v", job)
		}
	})

	t.Run("approved HITL decision stays separate from Job.status", func(t *testing.T) {
		req := httptest.NewRequest("PATCH", "/api/v1/jobs/"+jobID+"/delivery", strings.NewReader(`{"status":"approved","workflow_run_id":"n8n-run-77"}`))
		w := httptest.NewRecorder()

		mux.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
		}
		job, err := st.GetJob(jobID)
		if err != nil {
			t.Fatalf("get job: %v", err)
		}
		if job.Status != models.JobCompleted {
			t.Fatalf("analyst approval must not mutate parse job status, got %+v", job)
		}
	})
}

func TestPprofRoutesRequireProfilingGate(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		server := NewServer(&config.Config{}, nil, nil, nil)
		req := httptest.NewRequest("GET", "/debug/pprof/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()

		server.routes().ServeHTTP(w, req)

		if w.Code != http.StatusNotFound {
			t.Fatalf("expected disabled pprof route to return 404, got %d", w.Code)
		}
	})

	t.Run("enabled allows localhost", func(t *testing.T) {
		server := NewServer(&config.Config{
			Profiling: config.ProfilingConfig{Enabled: true},
		}, nil, nil, nil)
		req := httptest.NewRequest("GET", "/debug/pprof/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()

		server.routes().ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected localhost pprof request to return 200, got %d body=%s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "Types of profiles available") {
			t.Fatalf("expected pprof index body, got %q", w.Body.String())
		}
	})

	t.Run("enabled rejects remote without token", func(t *testing.T) {
		server := NewServer(&config.Config{
			Profiling: config.ProfilingConfig{
				Enabled:    true,
				AdminToken: "profile-secret",
			},
		}, nil, nil, nil)
		req := httptest.NewRequest("GET", "/debug/pprof/", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		w := httptest.NewRecorder()

		server.routes().ServeHTTP(w, req)

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected remote pprof request without token to return 403, got %d", w.Code)
		}
	})

	t.Run("enabled allows matching admin token", func(t *testing.T) {
		server := NewServer(&config.Config{
			Profiling: config.ProfilingConfig{
				Enabled:    true,
				AdminToken: "profile-secret",
			},
		}, nil, nil, nil)
		req := httptest.NewRequest("GET", "/debug/pprof/goroutine", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		req.Header.Set("X-Profiling-Token", "profile-secret")
		w := httptest.NewRecorder()

		server.routes().ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected remote pprof request with token to return 200, got %d body=%s", w.Code, w.Body.String())
		}
	})
}

func TestRuntimeHealthAggregation(t *testing.T) {
	st := setupTestStore(t)
	server := NewServer(&config.Config{
		ToolServerPort: 8765,
		OutputDir:      t.TempDir(),
		Postgres: config.PostgresConfig{
			Enabled: true,
		},
		Redis: config.RedisConfig{
			Enabled: true,
		},
	}, nil, st, &MockQueue{
		Health: queue.Health{
			Redis:                    queue.ComponentUp,
			RedisLatencyMS:           2.5,
			QueueDepth:               3,
			InFlightJobs:             1,
			RetryCount:               2,
			DeadLetterCount:          1,
			OldestQueuedJobAgeSecond: 42,
			ActiveWorkerCount:        1,
			StaleWorkerCount:         0,
			Workers: []queue.WorkerSnapshot{
				{
					ID:           "worker-1",
					Hostname:     "host-a",
					PID:          1234,
					Status:       queue.WorkerStatusBusy,
					CurrentJobID: "job-1",
					UpdatedAt:    time.Now(),
				},
			},
		},
	})
	server.diskChecker = func(paths []string) []diskHealth {
		return []diskHealth{
			{Path: paths[0], Status: ComponentUp, FreeBytes: 99_000_000, TotalBytes: 100_000_000},
		}
	}

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	server.routes().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", w.Code)
	}

	var health healthResponse
	if err := json.NewDecoder(w.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != ComponentUp {
		t.Fatalf("Expected aggregate status up, got %q", health.Status)
	}
	if health.Postgres != ComponentUp || health.PostgresLatencyMS <= 0 {
		t.Fatalf("Expected postgres up with latency, got %+v", health)
	}
	if health.Redis != ComponentUp || health.RedisLatencyMS != 2.5 {
		t.Fatalf("Expected redis up with latency, got %+v", health)
	}
	if health.QueueDepth != 3 || health.InFlightJobs != 1 || health.RetryCount != 2 || health.DeadLetterCount != 1 {
		t.Fatalf("Unexpected queue counts: %+v", health)
	}
	if health.OldestQueuedJobAgeSeconds != 42 {
		t.Fatalf("Expected oldest queued age 42, got %d", health.OldestQueuedJobAgeSeconds)
	}
	if health.ActiveWorkerCount != 1 || health.StaleWorkerCount != 0 || len(health.Workers) != 1 {
		t.Fatalf("Unexpected worker health: %+v", health)
	}
	if health.DiskFreeBytes != 99_000_000 || len(health.Disk) != 1 {
		t.Fatalf("Unexpected disk health: %+v", health)
	}
	if len(health.Errors) != 0 {
		t.Fatalf("Expected no component errors, got %+v", health.Errors)
	}
}

func TestRuntimeHealthDegradedAggregation(t *testing.T) {
	st := setupTestStore(t)
	server := NewServer(&config.Config{
		OutputDir: t.TempDir(),
		Postgres: config.PostgresConfig{
			Enabled: true,
		},
		Redis: config.RedisConfig{
			Enabled: true,
		},
	}, nil, st, &MockQueue{
		Health: queue.Health{
			Redis:                    queue.ComponentUp,
			QueueDepth:               4,
			InFlightJobs:             0,
			RetryCount:               0,
			DeadLetterCount:          0,
			OldestQueuedJobAgeSecond: 120,
			ActiveWorkerCount:        0,
			StaleWorkerCount:         1,
			Workers: []queue.WorkerSnapshot{
				{ID: "worker-stale", Status: queue.WorkerStatusStale, UpdatedAt: time.Now().Add(-time.Hour), Stale: true},
			},
		},
	})
	server.diskChecker = func(paths []string) []diskHealth {
		return []diskHealth{
			{Path: paths[0], Status: ComponentDegraded, FreeBytes: 1, TotalBytes: 100, Error: "free space below threshold"},
		}
	}

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	server.routes().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", w.Code)
	}

	var health healthResponse
	if err := json.NewDecoder(w.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != ComponentDegraded {
		t.Fatalf("Expected aggregate status degraded, got %+v", health)
	}
	if health.Postgres != ComponentUp {
		t.Fatalf("Expected postgres up, got %+v", health)
	}
	if health.Redis != ComponentUp {
		t.Fatalf("Expected redis up, got %+v", health)
	}
	if health.ActiveWorkerCount != 0 || health.StaleWorkerCount != 1 {
		t.Fatalf("Expected zero active and one stale worker, got %+v", health)
	}
	if health.DiskFreeBytes != 1 || health.Disk[0].Status != ComponentDegraded {
		t.Fatalf("Expected low disk degraded state, got %+v", health)
	}
	if len(health.Errors) < 2 {
		t.Fatalf("Expected worker and disk errors, got %+v", health.Errors)
	}
}

func TestRuntimeHealthDownAggregation(t *testing.T) {
	st := setupTestStore(t)
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	server := NewServer(&config.Config{
		OutputDir: t.TempDir(),
		Postgres: config.PostgresConfig{
			Enabled: true,
		},
		Redis: config.RedisConfig{
			Enabled: true,
		},
	}, nil, st, &MockQueue{
		Health: queue.Health{
			Redis:      queue.ComponentDown,
			RedisError: "dial tcp redis:6379: connect: connection refused",
		},
	})
	server.diskChecker = func(paths []string) []diskHealth {
		return []diskHealth{
			{Path: paths[0], Status: ComponentUp, FreeBytes: 100, TotalBytes: 100},
		}
	}

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	server.routes().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", w.Code)
	}

	var health healthResponse
	if err := json.NewDecoder(w.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != ComponentDown {
		t.Fatalf("Expected aggregate status down, got %+v", health)
	}
	if health.Postgres != ComponentDown || health.PostgresError == "" {
		t.Fatalf("Expected postgres down with error, got %+v", health)
	}
	if health.Redis != ComponentDown || health.RedisError == "" {
		t.Fatalf("Expected redis down with error, got %+v", health)
	}
	if len(health.Errors) < 3 {
		t.Fatalf("Expected DB, Redis, and worker errors, got %+v", health.Errors)
	}
}

func TestObservabilityBaselineOpenAPIContract(t *testing.T) {
	var spec struct {
		Servers []struct {
			URL string `yaml:"url"`
		} `yaml:"servers"`
		Paths map[string]struct {
			Servers []struct {
				URL string `yaml:"url"`
			} `yaml:"servers"`
			Get *struct {
				Responses map[string]struct {
					Content map[string]struct {
						Schema struct {
							Ref         string `yaml:"$ref"`
							Type        string `yaml:"type"`
							Description string `yaml:"description"`
						} `yaml:"schema"`
					} `yaml:"content"`
				} `yaml:"responses"`
			} `yaml:"get"`
			Post  *struct{} `yaml:"post"`
			Patch *struct{} `yaml:"patch"`
		} `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Type       string `yaml:"type"`
				Properties map[string]struct {
					Type string   `yaml:"type"`
					Enum []string `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}

	if err := yaml.Unmarshal(docs.OpenAPISpec, &spec); err != nil {
		t.Fatalf("parse OpenAPI spec: %v", err)
	}

	if len(spec.Servers) != 1 || spec.Servers[0].URL != "/api/v1" {
		t.Fatalf("Expected global OpenAPI server /api/v1, got %+v", spec.Servers)
	}

	for _, path := range []string{"/jobs", "/jobs/{id}", "/jobs/{id}/stream"} {
		if _, ok := spec.Paths[path]; !ok {
			t.Fatalf("Expected OpenAPI path %s", path)
		}
	}
	for _, path := range []string{"/jobs/{id}/delivery", "/jobs/{id}/delivery/attempts"} {
		item, ok := spec.Paths[path]
		if !ok {
			t.Fatalf("Expected OpenAPI path %s", path)
		}
		if path == "/jobs/{id}/delivery" && (item.Get == nil || item.Patch == nil) {
			t.Fatalf("Expected GET and PATCH operations for %s", path)
		}
		if path == "/jobs/{id}/delivery/attempts" && item.Post == nil {
			t.Fatalf("Expected POST operation for %s", path)
		}
	}

	if item, ok := spec.Paths["/jobs/{id}/findings"]; !ok || item.Get == nil || item.Post == nil {
		t.Fatal("Expected GET and POST operations for /jobs/{id}/findings")
	}

	for _, path := range []string{"/health", "/metrics"} {
		item, ok := spec.Paths[path]
		if !ok {
			t.Fatalf("Expected OpenAPI path %s", path)
		}
		if len(item.Servers) != 1 || item.Servers[0].URL != "/" {
			t.Fatalf("Expected %s to override server URL to /, got %+v", path, item.Servers)
		}
		if item.Get == nil {
			t.Fatalf("Expected GET operation for %s", path)
		}
	}

	health, ok := spec.Components.Schemas["HealthResponse"]
	if !ok {
		t.Fatal("Expected HealthResponse schema")
	}
	if health.Type != "object" {
		t.Fatalf("Expected HealthResponse object schema, got %q", health.Type)
	}
	if got := health.Properties["status"].Enum; len(got) != 3 || got[0] != "up" || got[1] != "degraded" || got[2] != "down" {
		t.Fatalf("Expected status enum [up degraded down], got %+v", got)
	}
	for _, field := range []string{
		"checked_at",
		"postgres",
		"postgres_latency_ms",
		"postgres_error",
		"redis",
		"redis_latency_ms",
		"redis_error",
		"queue_depth",
		"in_flight_jobs",
		"retry_count",
		"dead_letter_count",
		"oldest_queued_job_age_seconds",
		"active_worker_count",
		"stale_worker_count",
		"workers",
		"disk_free_bytes",
		"disk",
		"errors",
	} {
		if _, ok := health.Properties[field]; !ok {
			t.Fatalf("Expected %s field in HealthResponse schema", field)
		}
	}

	streamSchema := spec.Paths["/jobs/{id}/stream"].Get.Responses["200"].Content["text/event-stream"].Schema
	if streamSchema.Type != "string" {
		t.Fatalf("Expected text/event-stream schema type string, got %q", streamSchema.Type)
	}
	if !strings.Contains(streamSchema.Description, "raw Job") {
		t.Fatalf("Expected stream description to define raw Job snapshots, got %q", streamSchema.Description)
	}
	if !strings.Contains(streamSchema.Description, "immediately") {
		t.Fatalf("Expected stream description to define immediate first snapshot, got %q", streamSchema.Description)
	}

	job := spec.Components.Schemas["Job"]
	for _, status := range job.Properties["status"].Enum {
		if status == "analyst_rejected" {
			t.Fatal("analyst_rejected must be represented as delivery/HITL state, not Job.status")
		}
	}
	for _, schema := range []string{"DeliveryState", "DeliveryAttempt", "DeliverySummary"} {
		if _, ok := spec.Components.Schemas[schema]; !ok {
			t.Fatalf("Expected OpenAPI schema %s", schema)
		}
	}
}

func TestServerJobs(t *testing.T) {
	cfg := &config.Config{ToolServerPort: 8765}
	mq := &MockQueue{}
	server := NewServer(cfg, nil, nil, mq)

	t.Run("POST /api/v1/jobs - success", func(t *testing.T) {
		body := `{"input_path": "data/test.pcap", "output_path": "./output"}`
		req := httptest.NewRequest("POST", "/api/v1/jobs", bytes.NewBufferString(body))
		w := httptest.NewRecorder()

		server.handleSubmitJob(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}

		var res map[string]string
		json.NewDecoder(w.Body).Decode(&res)
		if res["status"] != "pending" {
			t.Errorf("Expected status pending, got %s", res["status"])
		}

		if len(mq.Published) != 1 {
			t.Errorf("Expected 1 published job, got %d", len(mq.Published))
		}
	})

	t.Run("POST /api/v1/jobs - missing input", func(t *testing.T) {
		body := `{"output_path": "./out"}`
		req := httptest.NewRequest("POST", "/api/v1/jobs", bytes.NewBufferString(body))
		w := httptest.NewRecorder()

		server.handleSubmitJob(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("Expected status 400, got %d", w.Code)
		}
	})
}

func TestServerJobStream(t *testing.T) {
	st := setupTestStore(t)
	server := NewServer(&config.Config{}, nil, st, nil)

	jobID := "test-job-stream"
	job := &models.Job{
		ID:     jobID,
		Status: models.JobPending,
	}
	st.SaveJob(job)

	t.Run("GET /api/v1/jobs/{id}/stream", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/jobs/"+jobID+"/stream", nil)
		// Use PathValue for standard library mux
		req.SetPathValue("id", jobID)

		ctx, cancel := context.WithCancel(context.Background())
		req = req.WithContext(ctx)

		w := httptest.NewRecorder()

		// Run handleJobStream in a goroutine because it's a blocking loop
		done := make(chan bool)
		go func() {
			server.handleJobStream(w, req)
			done <- true
		}()

		// Wait for at least one ticker cycle (2s)
		// To speed up tests we could mock the ticker, but for a simple test we just wait a bit
		// Actually, let's update the job status in the background to trigger completion
		go func() {
			time.Sleep(2500 * time.Millisecond)
			job.Status = models.JobCompleted
			st.SaveJob(job)
			// Wait another cycle for the stream to pick up completion and exit
		}()

		select {
		case <-done:
			// Success
		case <-time.After(6 * time.Second):
			cancel()
			t.Fatal("Test timed out waiting for job stream to complete")
		}

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}

		if w.Header().Get("Content-Type") != "text/event-stream" {
			t.Errorf("Expected content-type text/event-stream, got %s", w.Header().Get("Content-Type"))
		}

		// Verify we got some data
		if w.Body.Len() == 0 {
			t.Error("Expected stream data, got empty body")
		}
	})
}

func TestServerJobStreamEmitsInitialSnapshotImmediately(t *testing.T) {
	st := setupTestStore(t)
	server := NewServer(&config.Config{}, nil, st, nil)

	jobID := "test-job-stream-immediate"
	if err := st.SaveJob(&models.Job{
		ID:        jobID,
		Status:    models.JobCompleted,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("save job: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req := httptest.NewRequest("GET", "/api/v1/jobs/"+jobID+"/stream", nil).WithContext(ctx)
	req.SetPathValue("id", jobID)
	w := httptest.NewRecorder()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		server.handleJobStream(w, req)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(250 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("timed out waiting for initial SSE job snapshot")
	}

	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("expected initial SSE snapshot within 250ms, took %s", elapsed)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "data: ") {
		t.Fatalf("expected SSE data frame, got %q", body)
	}
	if !strings.Contains(body, `"id":"`+jobID+`"`) || !strings.Contains(body, `"status":"completed"`) {
		t.Fatalf("expected completed Job JSON in SSE body, got %q", body)
	}
}
