package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"wiremind/config"
	"wiremind/docs"
	"wiremind/internal/models"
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
}

func (m *MockQueue) PublishJob(ctx context.Context, job queue.Job) error {
	m.Published = append(m.Published, job)
	return nil
}

func TestObservabilityBaselineRoutesAndResponses(t *testing.T) {
	st := setupTestStore(t)
	server := NewServer(&config.Config{
		ToolServerPort: 8765,
		Postgres: config.PostgresConfig{
			Enabled: true,
		},
	}, nil, st, &MockQueue{})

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

		var health map[string]string
		if err := json.NewDecoder(w.Body).Decode(&health); err != nil {
			t.Fatalf("decode health: %v", err)
		}
		if health["status"] != "up" {
			t.Fatalf("Expected status up, got %q", health["status"])
		}
		if health["postgres"] != "up" {
			t.Fatalf("Expected postgres up, got %q", health["postgres"])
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
			Post *struct{} `yaml:"post"`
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
	if got := health.Properties["status"].Enum; len(got) != 2 || got[0] != "up" || got[1] != "degraded" {
		t.Fatalf("Expected status enum [up degraded], got %+v", got)
	}
	if _, ok := health.Properties["postgres"]; !ok {
		t.Fatal("Expected postgres field in HealthResponse schema")
	}

	streamSchema := spec.Paths["/jobs/{id}/stream"].Get.Responses["200"].Content["text/event-stream"].Schema
	if streamSchema.Type != "string" {
		t.Fatalf("Expected text/event-stream schema type string, got %q", streamSchema.Type)
	}
	if !strings.Contains(streamSchema.Description, "raw Job") {
		t.Fatalf("Expected stream description to define raw Job snapshots, got %q", streamSchema.Description)
	}
}

func TestServerJobs(t *testing.T) {
	cfg := &config.Config{ToolServerPort: 8765}
	mq := &MockQueue{}
	server := NewServer(cfg, nil, nil, mq)

	t.Run("POST /api/v1/jobs - success", func(t *testing.T) {
		body := `{"input_path": "test.pcap", "output_path": "./out"}`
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
