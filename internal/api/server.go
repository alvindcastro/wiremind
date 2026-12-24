package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"gorm.io/gorm"
	"wiremind/config"
	"wiremind/docs"
	"wiremind/internal/apikey"
	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/queue"
	"wiremind/internal/store"
)

// Server provides a JSON API for retrieving enriched forensics results.
type Server struct {
	cfg         *config.Config
	pipeline    iocUpdater
	store       *store.PostgresStore
	queue       healthQueue
	metrics     *observability.Metrics
	results     models.EnrichedResult
	mu          sync.RWMutex
	diskChecker diskCheckFunc
	// checkTimeout limits the check of each dependency on its own.
	checkTimeout time.Duration
}

type iocUpdater interface {
	AddIOCMatch(indicator string, source string, iocType models.IOCType, severity models.IOCSeverity)
}

type healthQueue interface {
	PublishJob(context.Context, queue.Job) error
	QueueHealth(context.Context, time.Duration) (queue.Health, error)
}

func NewServer(cfg *config.Config, p iocUpdater, s *store.PostgresStore, q healthQueue) *Server {
	// Without this, a nil *queue.RedisQueue would pass every "is there a queue" check.
	if redis, ok := q.(*queue.RedisQueue); ok && redis == nil {
		q = nil
	}
	return &Server{
		cfg:          cfg,
		pipeline:     p,
		store:        s,
		queue:        q,
		metrics:      observability.DefaultMetrics(),
		diskChecker:  checkDiskHealth,
		checkTimeout: 5 * time.Second,
	}
}

// UpdateResults replaces the current in-memory dataset with a new enriched result.
func (s *Server) UpdateResults(res models.EnrichedResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results = res
	slog.Info("api server: dataset updated", "flows", len(res.Flows))
}

// Handler returns the whole API, including the check on browser requests.
func (s *Server) Handler() http.Handler {
	return corsMiddleware(s.cfg.CORS.AllowedOrigins)(s.routes())
}

func (s *Server) Start() error {
	if s.cfg.APIKeysRequired && s.store == nil {
		return errors.New("API keys are required, but they are kept in the database and it is not enabled")
	}
	addr := s.cfg.ToolServerAddr()
	slog.Info("api server starting", "addr", addr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.refreshMetrics(ctx, metricsRefreshInterval)

	return http.ListenAndServe(addr, s.Handler())
}

type route struct {
	pattern    string
	endpoint   string // name in metrics and traces; empty to leave it out of them
	permission apikey.Permission
	handler    http.HandlerFunc
}

// apiRoutes lists every endpoint that needs a permission. Keep x-permission in
// docs/openapi.yaml in step; a test compares them.
func (s *Server) apiRoutes() []route {
	return []route{
		{"GET /api/v1/flows", "flows", apikey.Read, s.handleFlows},
		{"GET /api/v1/flows/search", "flow_search", apikey.Read, s.handleFlows},
		{"GET /api/v1/threats", "threats", apikey.Read, s.handleThreats},
		{"GET /api/v1/jobs", "list_jobs", apikey.Read, s.handleListJobs},
		{"POST /api/v1/jobs", "submit_job", apikey.Write, s.handleSubmitJob},
		{"GET /api/v1/jobs/{id}", "get_job", apikey.Read, s.handleGetJob},
		{"GET /api/v1/jobs/{id}/delivery", "get_job_delivery", apikey.Read, s.handleGetJobDelivery},
		{"PATCH /api/v1/jobs/{id}/delivery", "update_job_delivery", apikey.Write, s.handleUpdateJobDelivery},
		{"POST /api/v1/jobs/{id}/delivery/attempts", "record_delivery_attempt", apikey.Write, s.handleRecordDeliveryAttempt},
		{"GET /api/v1/jobs/{id}/findings", "get_job_findings", apikey.Read, s.handleGetJobFindings},
		{"POST /api/v1/jobs/{id}/findings", "save_job_findings", apikey.Write, s.handleSaveJobFindings},
		{"POST /api/v1/jobs/{id}/unmask", "unmask", apikey.Unmask, s.handleUnmask},
		{"GET /api/v1/jobs/{id}/stream", "", apikey.Read, s.handleJobStream}, // stays open, so its duration is not a latency
		{"GET /api/v1/masked/jobs", "masked_jobs", apikey.Masked, s.handleMaskedJobs},
		{"GET /api/v1/masked/jobs/{id}/overview", "masked_overview", apikey.Masked, s.handleMaskedOverview},
		{"GET /api/v1/masked/jobs/{id}/flows", "masked_flows", apikey.Masked, s.handleMaskedFlows},
		{"GET /api/v1/masked/jobs/{id}/flows/{flow}", "masked_flow", apikey.Masked, s.handleMaskedFlow},
		{"GET /api/v1/masked/jobs/{id}/events", "masked_events", apikey.Masked, s.handleMaskedEvents},
		{"GET /api/v1/masked/jobs/{id}/hosts/{host}", "masked_host", apikey.Masked, s.handleMaskedHost},
		{"GET /api/v1/masked/jobs/{id}/findings", "masked_findings", apikey.Masked, s.handleMaskedFindings},
		{"GET /api/v1/dns", "dns", apikey.Read, s.handleDNS},
		{"GET /api/v1/tls", "tls", apikey.Read, s.handleTLS},
		{"GET /api/v1/http", "http", apikey.Read, s.handleHTTP},
		{"GET /api/v1/icmp", "icmp", apikey.Read, s.handleICMP},
		{"GET /api/v1/stats", "stats", apikey.Read, s.handleStats},
		{"GET /api/v1/config/ioc", "list_ioc", apikey.Read, s.handleListIOC},
		{"POST /api/v1/config/ioc", "add_ioc", apikey.Admin, s.handleAddIOC},
		{"DELETE /api/v1/config/ioc/{id}", "delete_ioc", apikey.Admin, s.handleDeleteIOC},
		{"PATCH /api/v1/config/pipeline", "update_config", apikey.Admin, s.handleUpdateConfig},
		{"POST /api/v1/capture/start", "start_capture", apikey.Admin, s.handleStartCapture},
		{"POST /api/v1/capture/stop", "stop_capture", apikey.Admin, s.handleStopCapture},
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	for _, route := range s.apiRoutes() {
		handler := s.require(route.permission, route.handler)
		if route.endpoint != "" {
			handler = s.instrument(route.endpoint, handler)
		}
		mux.HandleFunc(route.pattern, handler)
	}

	// These stay open. None of them holds evidence.
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.Handle("GET /metrics", s.metrics.Handler())
	mux.HandleFunc("GET /openapi.yaml", handleOpenAPISpec)
	mux.HandleFunc("GET /docs", handleSwaggerUI)
	s.registerPprofRoutes(mux)

	return correlationMiddleware(accessLogMiddleware(recoveryMiddleware(mux)))
}

// corsMiddleware refuses browser requests from sites other than the allowed ones.
//
// Leaving out the CORS headers is not enough. A browser still sends another site's
// POST and only hides the reply, and a site that points its own name at 127.0.0.1
// needs no CORS at all. Tools such as curl and the Python agents send no Origin and
// are not affected.
func corsMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	allowAll := slices.Contains(allowedOrigins, "*")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			listed := slices.Contains(allowedOrigins, origin)

			switch {
			case allowAll:
				w.Header().Set("Access-Control-Allow-Origin", "*")
			case !hostAllowed(r.Host, allowedOrigins):
				http.Error(w, "host not allowed", http.StatusForbidden)
				return
			case origin != "" && !listed && !sameOrigin(origin, r.Host):
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			case listed:
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
			}

			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-Request-ID, X-Trace-ID, traceparent, tracestate")
			w.Header().Set("Access-Control-Max-Age", "86400")

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// hostAllowed accepts names that a public website cannot have: addresses, single
// words such as "localhost" or a container name, and Docker's ".internal" names. The
// hosts of allowed origins are accepted too.
func hostAllowed(hostport string, allowedOrigins []string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".internal") || net.ParseIP(host) != nil {
		return true
	}
	return slices.ContainsFunc(allowedOrigins, func(origin string) bool {
		u, err := url.Parse(origin)
		return err == nil && strings.EqualFold(u.Hostname(), host)
	})
}

func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, host)
}

func (s *Server) instrument(endpoint string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		ctx, span := observability.StartSpan(r.Context(), endpoint,
			attribute.String("http.request.method", r.Method),
			attribute.String("http.route", routePattern(r)),
		)
		r = r.WithContext(ctx)

		defer func() {
			if recovered := recover(); recovered != nil {
				rw.status = http.StatusInternalServerError
				span.SetAttributes(attribute.Int("http.response.status_code", rw.status))
				observability.SetSpanErrorClass(span, "panic")
				span.End()
				s.metrics.ObserveAPIRequest(r.Method, endpoint, rw.status, time.Since(start))
				panic(recovered)
			}
			span.SetAttributes(attribute.Int("http.response.status_code", rw.status))
			if rw.status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, "http_5xx")
			}
			span.End()
			s.metrics.ObserveAPIRequest(r.Method, endpoint, rw.status, time.Since(start))
		}()

		handler(rw, r)
	}
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Flush() {
	if flusher, ok := rw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		limit := 100
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
			limit = l
		}
		jobID := r.URL.Query().Get("job_id")
		srcIP := r.URL.Query().Get("src_ip")
		dstIP := r.URL.Query().Get("dst_ip")
		protocol := r.URL.Query().Get("protocol")

		flows, err := s.store.GetFlows(limit, jobID, srcIP, dstIP, protocol)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		s.writeJSON(w, flows)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeJSON(w, s.results.Flows)
}

func (s *Server) handleThreats(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	limit := 100
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}

	threats, err := s.store.GetThreats(limit, r.URL.Query().Get("job_id"))
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, threats)
}

func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		limit := 100
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
			limit = l
		}
		jobID := r.URL.Query().Get("job_id")
		query := r.URL.Query().Get("query")

		events, err := s.store.GetDNSEvents(limit, jobID, query)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		s.writeJSON(w, events)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeJSON(w, s.results.DNS)
}

func (s *Server) handleTLS(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		limit := 100
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
			limit = l
		}
		jobID := r.URL.Query().Get("job_id")
		sni := r.URL.Query().Get("sni")

		events, err := s.store.GetTLSEvents(limit, jobID, sni)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		s.writeJSON(w, events)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeJSON(w, s.results.TLS)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		limit := 100
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
			limit = l
		}
		jobID := r.URL.Query().Get("job_id")
		host := r.URL.Query().Get("host")

		events, err := s.store.GetHTTPEvents(limit, jobID, host)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		s.writeJSON(w, events)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeJSON(w, s.results.HTTP)
}

func (s *Server) handleICMP(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		limit := 100
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
			limit = l
		}
		jobID := r.URL.Query().Get("job_id")

		events, err := s.store.GetICMPEvents(limit, jobID)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		s.writeJSON(w, events)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeJSON(w, s.results.ICMP)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		counts, err := s.store.CountEvidence(r.URL.Query().Get("job_id"))
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		s.writeJSON(w, counts)
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	s.writeJSON(w, models.EvidenceCounts{
		Flows: int64(len(s.results.Flows)),
		DNS:   int64(len(s.results.DNS)),
		TLS:   int64(len(s.results.TLS)),
		HTTP:  int64(len(s.results.HTTP)),
		ICMP:  int64(len(s.results.ICMP)),
	})
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}

	jobs, err := s.store.GetJobs(limit)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, jobs)
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}

	job, err := s.store.GetJob(id)
	if err != nil {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	s.writeJSON(w, job)
}

func (s *Server) handleGetJobDelivery(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}
	if _, err := s.store.GetJob(id); err != nil {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	var state *models.DeliveryState
	state, err := s.store.GetDeliveryState(id)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		state = nil
	}

	attempts, err := s.store.GetDeliveryAttempts(id, 50)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	s.refreshDeliveryHITLPendingMetric()
	s.writeJSON(w, models.DeliverySummary{
		JobID:    id,
		State:    state,
		Attempts: attempts,
	})
}

func (s *Server) handleUpdateJobDelivery(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}
	if _, err := s.store.GetJob(id); err != nil {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	var req struct {
		Status        models.DeliveryStatus `json:"status"`
		WorkflowRunID string                `json:"workflow_run_id"`
		RetryCount    int                   `json:"retry_count"`
		LastError     string                `json:"last_error"`
		ArtifactPaths []string              `json:"artifact_paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !validDeliveryStatus(req.Status) {
		http.Error(w, "invalid delivery status", http.StatusBadRequest)
		return
	}

	state, err := s.store.GetDeliveryState(id)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		state = &models.DeliveryState{JobID: id}
	}
	state.Status = req.Status
	state.WorkflowRunID = req.WorkflowRunID
	state.RetryCount = req.RetryCount
	state.LastError = req.LastError
	if req.ArtifactPaths != nil {
		state.ArtifactPaths = req.ArtifactPaths
	}

	if err := s.store.SaveDeliveryState(state); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if req.Status == models.DeliveryStatusApproved || req.Status == models.DeliveryStatusRejected {
		s.metrics.RecordDeliveryHITLDecision(string(req.Status))
	}
	s.refreshDeliveryHITLPendingMetric()
	slog.Info("delivery state updated",
		"job_id", id,
		"workflow_run_id", req.WorkflowRunID,
		"delivery_status", req.Status,
		"stage", "delivery",
		"error_class", deliveryErrorClass(req.LastError),
	)
	s.writeJSON(w, state)
}

func (s *Server) handleRecordDeliveryAttempt(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}
	if _, err := s.store.GetJob(id); err != nil {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	var attempt models.DeliveryAttempt
	if err := json.NewDecoder(r.Body).Decode(&attempt); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !validDeliveryChannel(attempt.Channel) {
		http.Error(w, "invalid delivery channel", http.StatusBadRequest)
		return
	}
	if !validDeliveryAttemptStatus(attempt.Status) {
		http.Error(w, "invalid delivery attempt status", http.StatusBadRequest)
		return
	}
	attempt.ID = 0
	attempt.JobID = id

	if err := s.store.SaveDeliveryAttempt(&attempt); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.metrics.RecordDeliveryAttempt(string(attempt.Channel), string(attempt.Status), time.Duration(attempt.DurationMS)*time.Millisecond)
	if attempt.Status == models.DeliveryAttemptFailure {
		s.metrics.RecordDeliveryFailure(string(attempt.Channel), deliveryErrorClass(attempt.Error))
	}
	slog.Info("delivery attempt recorded",
		"job_id", id,
		"workflow_run_id", attempt.WorkflowRunID,
		"delivery_channel", attempt.Channel,
		"delivery_status", attempt.Status,
		"stage", "delivery",
		"error_class", deliveryErrorClass(attempt.Error),
	)
	s.writeJSON(w, attempt)
}

func (s *Server) refreshDeliveryHITLPendingMetric() {
	if s.store == nil {
		return
	}
	count, err := s.store.CountDeliveryStatesByStatus(models.DeliveryStatusPendingHITL)
	if err != nil {
		return
	}
	s.metrics.SetDeliveryHITLPending(count)
}

func (s *Server) handleJobStream(w http.ResponseWriter, r *http.Request) {
	_, span := observability.StartSpan(r.Context(), "sse_subscription",
		attribute.String("sse.stream", "job_status"),
	)
	defer span.End()

	endStream := s.metrics.StartSSEStream("job_status")
	streamStatus := observability.SSECompleted
	defer func() {
		span.SetAttributes(attribute.String("sse.status", string(streamStatus)))
		endStream(streamStatus)
	}()

	if s.store == nil {
		streamStatus = observability.SSEErrored
		s.metrics.RecordSSEError("job_status", "persistence_disabled")
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}

	id := r.PathValue("id")
	if id == "" {
		streamStatus = observability.SSEErrored
		s.metrics.RecordSSEError("job_status", "missing_job_id")
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}
	span.SetAttributes(attribute.String("job.id", id))

	flusher, ok := w.(http.Flusher)
	if !ok {
		streamStatus = observability.SSEErrored
		s.metrics.RecordSSEError("job_status", "streaming_unsupported")
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	writeSnapshot := func() bool {
		job, err := s.store.GetJob(id)
		if err != nil {
			slog.Error("stream: job fetch failed", "id", id, "err", err)
			streamStatus = observability.SSEErrored
			s.metrics.RecordSSEError("job_status", "job_fetch_failed")
			return true
		}

		data, _ := json.Marshal(job)
		fmt.Fprintf(w, "data: %s\n\n", data)
		flusher.Flush()
		s.metrics.RecordSSEEvent("job_status")

		return job.Status == models.JobCompleted || job.Status == models.JobFailed
	}

	if writeSnapshot() {
		return
	}

	ctx := r.Context()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			streamStatus = observability.SSEClientClosed
			s.metrics.RecordSSEDisconnect("job_status")
			return
		case <-ticker.C:
			if writeSnapshot() {
				return
			}
		}
	}
}

func (s *Server) handleSubmitJob(w http.ResponseWriter, r *http.Request) {
	if s.queue == nil {
		http.Error(w, "async queue disabled", http.StatusNotImplemented)
		return
	}

	var req struct {
		InputPath  string `json:"input_path"`
		OutputPath string `json:"output_path"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.InputPath == "" {
		http.Error(w, "input_path is required", http.StatusBadRequest)
		return
	}
	if _, _, err := queue.JobFolders(s.cfg).Resolve(req.InputPath, req.OutputPath); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	jobID := uuid.New().String()
	job := queue.Job{
		ID:         jobID,
		InputPath:  req.InputPath,
		OutputPath: req.OutputPath,
		RequestID:  observability.RequestID(r.Context()),
		TraceID:    observability.TraceID(r.Context()),
		CreatedAt:  time.Now(),
	}
	job.InjectTraceContext(r.Context())

	// Persist job as pending if DB enabled
	if s.store != nil {
		dbJob := &models.Job{
			ID:         job.ID,
			InputPath:  job.InputPath,
			OutputPath: job.OutputPath,
			Status:     models.JobPending,
			CreatedAt:  job.CreatedAt,
		}
		if err := s.store.SaveJob(dbJob); err != nil {
			slog.Error("failed to persist job status", "err", err, "job_id", jobID)
		}
	}

	publishCtx, publishSpan := observability.StartSpan(r.Context(), "redis_publish",
		attribute.String("job.id", job.ID),
		attribute.String("messaging.system", "redis"),
		attribute.String("messaging.destination.name", queue.QueueName),
	)
	if err := s.queue.PublishJob(publishCtx, job); err != nil {
		observability.RecordSpanError(publishSpan, err)
		publishSpan.End()
		slog.Error("failed to publish job", "err", err, "job_id", jobID)
		http.Error(w, "failed to enqueue job", http.StatusInternalServerError)
		return
	}
	publishSpan.End()

	s.writeJSON(w, map[string]string{
		"job_id": jobID,
		"status": "pending",
	})
}

// refreshMetrics keeps the queue, dependency, and delivery numbers current until ctx
// ends. It runs beside the requests, so that a slow database cannot hold up /metrics and
// make the API look down to Prometheus.
func (s *Server) refreshMetrics(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		health := s.checkHealth(ctx)
		if health.Postgres != ComponentDown {
			s.refreshDeliveryHITLPendingMetric()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// checkHealth looks at the dependencies and updates the metrics to match.
func (s *Server) checkHealth(ctx context.Context) healthResponse {
	health := s.buildHealth(ctx)
	s.metrics.ObserveDependencyLatency("postgres", "ping", string(health.Postgres), time.Duration(health.PostgresLatencyMS*float64(time.Millisecond)))
	s.metrics.ObserveQueue(observability.QueueStats{
		PendingDepth:        health.QueueDepth,
		InFlightJobs:        health.InFlightJobs,
		RetryCount:          health.RetryCount,
		DeadLetterCount:     health.DeadLetterCount,
		OldestJobAgeSeconds: health.OldestQueuedJobAgeSeconds,
		ActiveWorkers:       health.ActiveWorkerCount,
		StaleWorkers:        health.StaleWorkerCount,
	})
	for _, err := range health.Errors {
		switch err.Component {
		case "postgres":
			s.metrics.RecordDependencyError("postgres", "ping", "down")
		}
	}
	return health
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	health := s.checkHealth(r.Context())
	// Names of machines and free disk space are not for everyone who can reach the port.
	if status, _ := s.authorize(r, apikey.Read); status != http.StatusOK {
		s.writeJSON(w, map[string]any{"status": health.Status})
		return
	}
	s.writeJSON(w, health)
}

func (s *Server) handleListIOC(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}
	limit := 100
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	entries, err := s.store.GetIOCEntries(limit)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, entries)
}

func (s *Server) handleAddIOC(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}
	var entry models.IOCEntry
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if entry.Indicator == "" || entry.Type == "" {
		http.Error(w, "indicator and type are required", http.StatusBadRequest)
		return
	}
	if entry.Source == "" {
		entry.Source = "manual"
	}
	if entry.Severity == "" {
		entry.Severity = models.IOCSeverityMedium
	}
	if err := s.store.SaveIOCEntry(&entry); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	// Dynamically update the matcher in the pipeline when it is available.
	if s.pipeline != nil {
		s.pipeline.AddIOCMatch(entry.Indicator, entry.Source, entry.Type, entry.Severity)
	}
	s.writeJSON(w, entry)
}

func (s *Server) handleDeleteIOC(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteIOCEntry(id); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}
	var req struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Key == "" {
		http.Error(w, "key is required", http.StatusBadRequest)
		return
	}
	cfg := &models.Config{Key: req.Key, Value: req.Value}
	if err := s.store.SaveConfig(cfg); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	// Note: In a real app, this would trigger a config reload or update the pipeline.
	// For now, we just persist it.
	s.writeJSON(w, cfg)
}

func (s *Server) handleStartCapture(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Interface string `json:"interface"`
		Filter    string `json:"filter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Interface == "" {
		http.Error(w, "interface is required", http.StatusBadRequest)
		return
	}
	job := &models.CaptureJob{
		Interface: req.Interface,
		Filter:    req.Filter,
		Status:    "running",
	}
	if s.store != nil {
		if err := s.store.SaveCaptureJob(job); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
	}
	// Trigger live capture logic (mocked for now)
	slog.Info("live capture started", "interface", req.Interface, "filter", req.Filter)
	s.writeJSON(w, job)
}

func (s *Server) handleStopCapture(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID uint `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if s.store != nil {
		if err := s.store.UpdateCaptureJobStatus(req.ID, "stopped"); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
	}
	slog.Info("live capture stopped", "id", req.ID)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("api: encode error", "err", err)
	}
}

func validDeliveryStatus(status models.DeliveryStatus) bool {
	switch status {
	case models.DeliveryStatusPending,
		models.DeliveryStatusPendingHITL,
		models.DeliveryStatusApproved,
		models.DeliveryStatusRejected,
		models.DeliveryStatusDelivering,
		models.DeliveryStatusDelivered,
		models.DeliveryStatusFailed:
		return true
	default:
		return false
	}
}

func validDeliveryChannel(channel models.DeliveryChannel) bool {
	switch channel {
	case models.DeliveryChannelSlack,
		models.DeliveryChannelEmail,
		models.DeliveryChannelJira,
		models.DeliveryChannelS3,
		models.DeliveryChannelConfluence:
		return true
	default:
		return false
	}
}

func validDeliveryAttemptStatus(status models.DeliveryAttemptStatus) bool {
	switch status {
	case models.DeliveryAttemptSuccess,
		models.DeliveryAttemptFailure,
		models.DeliveryAttemptRetryScheduled,
		models.DeliveryAttemptDryRun:
		return true
	default:
		return false
	}
}

func deliveryErrorClass(errText string) string {
	switch errText {
	case "":
		return "none"
	case "missing_artifact", "connector_timeout", "connector_error", "auth_failed", "rate_limited", "timeout":
		return errText
	default:
		return "unknown"
	}
}

func handleOpenAPISpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(docs.OpenAPISpec)
}

func handleSwaggerUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, swaggerUIHTML)
}

const swaggerUIHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Wiremind API Docs</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    SwaggerUIBundle({
      url: "/openapi.yaml",
      dom_id: "#swagger-ui",
      presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
      layout: "BaseLayout",
      deepLinking: true,
    });
  </script>
</body>
</html>`
