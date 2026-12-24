package observability

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

type JobLifecycleEvent string

const (
	JobSubmitted    JobLifecycleEvent = "submitted"
	JobClaimed      JobLifecycleEvent = "claimed"
	JobStarted      JobLifecycleEvent = "started"
	JobCompleted    JobLifecycleEvent = "completed"
	JobFailed       JobLifecycleEvent = "failed"
	JobRetried      JobLifecycleEvent = "retried"
	JobDeadLettered JobLifecycleEvent = "dead_lettered"
)

type CacheResult string

const (
	CacheHit  CacheResult = "hit"
	CacheMiss CacheResult = "miss"
)

type SSEEndStatus string

const (
	SSECompleted    SSEEndStatus = "completed"
	SSEClientClosed SSEEndStatus = "client_closed"
	SSEErrored      SSEEndStatus = "error"
)

type ParseStats struct {
	Packets         int
	Bytes           int64
	Flows           int
	Events          map[string]int
	PacketProtocols map[string]int
}

type EnrichmentStats struct {
	Flows  int
	Events map[string]int
}

type QueueStats struct {
	PendingDepth        int
	InFlightJobs        int
	RetryCount          int
	DeadLetterCount     int
	OldestJobAgeSeconds int64
	ActiveWorkers       int
	StaleWorkers        int
}

type Metrics struct {
	gatherer prometheus.Gatherer

	apiRequestsTotal   *prometheus.CounterVec
	apiRequestDuration *prometheus.HistogramVec

	jobLifecycleTotal *prometheus.CounterVec

	parserPacketsTotal         prometheus.Counter
	parserBytesTotal           prometheus.Counter
	parserFlowsTotal           prometheus.Counter
	parserProtocolPacketsTotal *prometheus.CounterVec
	parserProtocolEventsTotal  *prometheus.CounterVec
	parserDuration             prometheus.Histogram

	enrichmentDuration     prometheus.Histogram
	enrichmentRecordsTotal *prometheus.CounterVec

	queueDepth               prometheus.Gauge
	queueInFlightJobs        prometheus.Gauge
	queueRetryCount          prometheus.Gauge
	queueDeadLetterCount     prometheus.Gauge
	queueOldestJobAgeSeconds prometheus.Gauge
	queueActiveWorkers       prometheus.Gauge
	queueStaleWorkers        prometheus.Gauge

	dependencyLatency *prometheus.HistogramVec
	dependencyErrors  *prometheus.CounterVec

	threatIntelCacheEvents *prometheus.CounterVec

	sseStreamsActive  *prometheus.GaugeVec
	sseStreamDuration *prometheus.HistogramVec
	sseEventsTotal    *prometheus.CounterVec
	sseDisconnects    *prometheus.CounterVec
	sseErrors         *prometheus.CounterVec
	authFailures      *prometheus.CounterVec

	deliveryAttempts      *prometheus.CounterVec
	deliveryFailures      *prometheus.CounterVec
	deliveryDuration      *prometheus.HistogramVec
	deliveryHITLPending   prometheus.Gauge
	deliveryHITLDecisions *prometheus.CounterVec
}

var (
	defaultMetrics     *Metrics
	defaultMetricsErr  error
	defaultMetricsOnce sync.Once
)

func DefaultMetrics() *Metrics {
	defaultMetricsOnce.Do(func() {
		defaultMetrics, defaultMetricsErr = newMetrics(prometheus.DefaultRegisterer, prometheus.DefaultGatherer)
	})
	if defaultMetricsErr != nil {
		panic(defaultMetricsErr)
	}
	return defaultMetrics
}

func NewMetrics(reg *prometheus.Registry) (*Metrics, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	return newMetrics(reg, reg)
}

func newMetrics(registerer prometheus.Registerer, gatherer prometheus.Gatherer) (*Metrics, error) {
	m := &Metrics{
		gatherer: gatherer,
		apiRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_api_requests_total",
			Help: "Total number of HTTP requests to the Wiremind API.",
		}, []string{"method", "endpoint", "status"}),
		apiRequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "wiremind_api_request_duration_seconds",
			Help:    "Duration of HTTP requests to the Wiremind API in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "endpoint"}),
		jobLifecycleTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_jobs_lifecycle_total",
			Help: "Total Wiremind jobs observed by lifecycle event.",
		}, []string{"event"}),
		parserPacketsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "wiremind_parser_packets_total",
			Help: "Total packets processed by the parser.",
		}),
		parserBytesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "wiremind_parser_bytes_total",
			Help: "Total bytes processed by the parser.",
		}),
		parserFlowsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "wiremind_parser_flows_total",
			Help: "Total flows reconstructed by the parser.",
		}),
		parserProtocolPacketsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_parser_protocol_packets_total",
			Help: "Total parser packets by protocol.",
		}, []string{"protocol"}),
		parserProtocolEventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_parser_protocol_events_total",
			Help: "Total parser protocol events extracted.",
		}, []string{"protocol"}),
		parserDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "wiremind_parser_duration_seconds",
			Help:    "Duration of parser runs in seconds.",
			Buckets: prometheus.DefBuckets,
		}),
		enrichmentDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "wiremind_enrichment_duration_seconds",
			Help:    "Duration of enrichment runs in seconds.",
			Buckets: prometheus.DefBuckets,
		}),
		enrichmentRecordsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_enrichment_records_total",
			Help: "Total enriched records by record type.",
		}, []string{"record_type"}),
		queueDepth: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_depth",
			Help: "Current pending Redis job queue depth.",
		}),
		queueInFlightJobs: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_in_flight_jobs",
			Help: "Current in-flight job count.",
		}),
		queueRetryCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_retry_count",
			Help: "Current Redis retry job count.",
		}),
		queueDeadLetterCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_dead_letter_count",
			Help: "Current Redis dead-letter job count.",
		}),
		queueOldestJobAgeSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_oldest_job_age_seconds",
			Help: "Age of the oldest pending queued job in seconds.",
		}),
		queueActiveWorkers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_active_workers",
			Help: "Current active worker heartbeat count.",
		}),
		queueStaleWorkers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_queue_stale_workers",
			Help: "Current stale worker heartbeat count.",
		}),
		dependencyLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "wiremind_dependency_latency_seconds",
			Help:    "Dependency operation latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"dependency", "operation", "status"}),
		dependencyErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_dependency_errors_total",
			Help: "Dependency operation errors by low-cardinality class.",
		}, []string{"dependency", "operation", "error_class"}),
		threatIntelCacheEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_threatintel_cache_events_total",
			Help: "Total threat-intel cache hits and misses.",
		}, []string{"result"}),
		sseStreamsActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "wiremind_sse_streams_active",
			Help: "Active SSE streams.",
		}, []string{"stream"}),
		sseStreamDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "wiremind_sse_stream_duration_seconds",
			Help:    "Duration of SSE streams in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"stream", "status"}),
		sseEventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_sse_events_total",
			Help: "Total SSE events emitted.",
		}, []string{"stream"}),
		sseDisconnects: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_sse_disconnects_total",
			Help: "Total SSE stream client disconnects.",
		}, []string{"stream"}),
		sseErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_sse_errors_total",
			Help: "Total SSE stream errors.",
		}, []string{"stream", "error_class"}),
		authFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_auth_failures_total",
			Help: "Total API requests refused because of their key.",
		}, []string{"reason"}),
		deliveryAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_delivery_attempts_total",
			Help: "Total report delivery attempts by channel and status.",
		}, []string{"channel", "status"}),
		deliveryFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_delivery_failures_total",
			Help: "Total report delivery failures by channel and low-cardinality error class.",
		}, []string{"channel", "error_class"}),
		deliveryDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "wiremind_delivery_duration_seconds",
			Help:    "Duration of report delivery attempts in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"channel", "status"}),
		deliveryHITLPending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "wiremind_delivery_hitl_pending",
			Help: "Current delivery records waiting for analyst HITL decision.",
		}),
		deliveryHITLDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "wiremind_delivery_hitl_decisions_total",
			Help: "Total HITL delivery decisions by decision.",
		}, []string{"decision"}),
	}

	collectors := []prometheus.Collector{
		m.apiRequestsTotal,
		m.apiRequestDuration,
		m.jobLifecycleTotal,
		m.parserPacketsTotal,
		m.parserBytesTotal,
		m.parserFlowsTotal,
		m.parserProtocolPacketsTotal,
		m.parserProtocolEventsTotal,
		m.parserDuration,
		m.enrichmentDuration,
		m.enrichmentRecordsTotal,
		m.queueDepth,
		m.queueInFlightJobs,
		m.queueRetryCount,
		m.queueDeadLetterCount,
		m.queueOldestJobAgeSeconds,
		m.queueActiveWorkers,
		m.queueStaleWorkers,
		m.dependencyLatency,
		m.dependencyErrors,
		m.threatIntelCacheEvents,
		m.sseStreamsActive,
		m.sseStreamDuration,
		m.sseEventsTotal,
		m.sseDisconnects,
		m.sseErrors,
		m.authFailures,
		m.deliveryAttempts,
		m.deliveryFailures,
		m.deliveryDuration,
		m.deliveryHITLPending,
		m.deliveryHITLDecisions,
	}
	for _, collector := range collectors {
		if err := registerer.Register(collector); err != nil {
			return nil, fmt.Errorf("register observability metric: %w", err)
		}
	}

	return m, nil
}

func (m *Metrics) Handler() http.Handler {
	if m == nil || m.gatherer == nil {
		return promhttp.Handler()
	}
	return promhttp.HandlerFor(m.gatherer, promhttp.HandlerOpts{})
}

// WorkerHandler serves the metrics of a worker process. It leaves out the queue and
// delivery numbers, because only the API keeps those up to date. A worker would report
// them as zero, and zero active workers is an alert.
func (m *Metrics) WorkerHandler() http.Handler {
	return promhttp.HandlerFor(prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
		families, err := m.gatherer.Gather()
		return slices.DeleteFunc(families, func(f *dto.MetricFamily) bool {
			return strings.HasPrefix(f.GetName(), "wiremind_queue_") || strings.HasPrefix(f.GetName(), "wiremind_delivery_")
		}), err
	}), promhttp.HandlerOpts{})
}

func (m *Metrics) ObserveAPIRequest(method, endpoint string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	m.apiRequestDuration.WithLabelValues(method, endpoint).Observe(duration.Seconds())
	m.apiRequestsTotal.WithLabelValues(method, endpoint, strconv.Itoa(status)).Inc()
}

func (m *Metrics) RecordJobLifecycle(event JobLifecycleEvent) {
	if m == nil || event == "" {
		return
	}
	m.jobLifecycleTotal.WithLabelValues(string(event)).Inc()
}

func (m *Metrics) ObserveParse(stats ParseStats, duration time.Duration) {
	if m == nil {
		return
	}
	m.parserPacketsTotal.Add(float64(stats.Packets))
	m.parserBytesTotal.Add(float64(stats.Bytes))
	m.parserFlowsTotal.Add(float64(stats.Flows))
	for protocol, count := range stats.PacketProtocols {
		if protocol != "" && count > 0 {
			m.parserProtocolPacketsTotal.WithLabelValues(protocol).Add(float64(count))
		}
	}
	for protocol, count := range stats.Events {
		if protocol != "" && count > 0 {
			m.parserProtocolEventsTotal.WithLabelValues(protocol).Add(float64(count))
		}
	}
	if duration >= 0 {
		m.parserDuration.Observe(duration.Seconds())
	}
}

func (m *Metrics) ObserveEnrichment(stats EnrichmentStats, duration time.Duration) {
	if m == nil {
		return
	}
	if stats.Flows > 0 {
		m.enrichmentRecordsTotal.WithLabelValues("flow").Add(float64(stats.Flows))
	}
	for recordType, count := range stats.Events {
		if recordType != "" && count > 0 {
			m.enrichmentRecordsTotal.WithLabelValues(recordType).Add(float64(count))
		}
	}
	if duration >= 0 {
		m.enrichmentDuration.Observe(duration.Seconds())
	}
}

func (m *Metrics) ObserveQueue(stats QueueStats) {
	if m == nil {
		return
	}
	m.queueDepth.Set(float64(stats.PendingDepth))
	m.queueInFlightJobs.Set(float64(stats.InFlightJobs))
	m.queueRetryCount.Set(float64(stats.RetryCount))
	m.queueDeadLetterCount.Set(float64(stats.DeadLetterCount))
	m.queueOldestJobAgeSeconds.Set(float64(stats.OldestJobAgeSeconds))
	m.queueActiveWorkers.Set(float64(stats.ActiveWorkers))
	m.queueStaleWorkers.Set(float64(stats.StaleWorkers))
}

func (m *Metrics) ObserveDependencyLatency(dependency, operation, status string, duration time.Duration) {
	if m == nil || dependency == "" || operation == "" || status == "" {
		return
	}
	if duration < 0 {
		return
	}
	m.dependencyLatency.WithLabelValues(dependency, operation, status).Observe(duration.Seconds())
}

func (m *Metrics) RecordDependencyError(dependency, operation, errorClass string) {
	if m == nil || dependency == "" || operation == "" || errorClass == "" {
		return
	}
	m.dependencyErrors.WithLabelValues(dependency, operation, errorClass).Inc()
}

func (m *Metrics) RecordThreatIntelCache(result CacheResult) {
	if m == nil || result == "" {
		return
	}
	m.threatIntelCacheEvents.WithLabelValues(string(result)).Inc()
}

func (m *Metrics) StartSSEStream(stream string) func(SSEEndStatus) {
	if m == nil || stream == "" {
		return func(SSEEndStatus) {}
	}
	start := time.Now()
	m.sseStreamsActive.WithLabelValues(stream).Inc()
	var once sync.Once
	return func(status SSEEndStatus) {
		once.Do(func() {
			if status == "" {
				status = SSECompleted
			}
			m.sseStreamsActive.WithLabelValues(stream).Dec()
			m.sseStreamDuration.WithLabelValues(stream, string(status)).Observe(time.Since(start).Seconds())
		})
	}
}

func (m *Metrics) RecordSSEEvent(stream string) {
	if m == nil || stream == "" {
		return
	}
	m.sseEventsTotal.WithLabelValues(stream).Inc()
}

func (m *Metrics) RecordSSEDisconnect(stream string) {
	if m == nil || stream == "" {
		return
	}
	m.sseDisconnects.WithLabelValues(stream).Inc()
}

// RecordAuthFailure counts a refused request. The reason is missing_key, refused_key, or
// missing_permission.
func (m *Metrics) RecordAuthFailure(reason string) {
	if m == nil {
		return
	}
	m.authFailures.WithLabelValues(reason).Inc()
}

func (m *Metrics) RecordSSEError(stream, errorClass string) {
	if m == nil || stream == "" || errorClass == "" {
		return
	}
	m.sseErrors.WithLabelValues(stream, errorClass).Inc()
}

func (m *Metrics) RecordDeliveryAttempt(channel, status string, duration time.Duration) {
	if m == nil {
		return
	}
	channel = deliveryChannelLabel(channel)
	status = deliveryAttemptStatusLabel(status)
	m.deliveryAttempts.WithLabelValues(channel, status).Inc()
	if duration >= 0 {
		m.deliveryDuration.WithLabelValues(channel, status).Observe(duration.Seconds())
	}
}

func (m *Metrics) RecordDeliveryFailure(channel, errorClass string) {
	if m == nil {
		return
	}
	m.deliveryFailures.WithLabelValues(deliveryChannelLabel(channel), deliveryErrorClassLabel(errorClass)).Inc()
}

func (m *Metrics) SetDeliveryHITLPending(count int64) {
	if m == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	m.deliveryHITLPending.Set(float64(count))
}

func (m *Metrics) RecordDeliveryHITLDecision(decision string) {
	if m == nil {
		return
	}
	m.deliveryHITLDecisions.WithLabelValues(deliveryDecisionLabel(decision)).Inc()
}

func deliveryChannelLabel(channel string) string {
	switch channel {
	case "slack", "email", "jira", "s3", "confluence":
		return channel
	default:
		return "unknown"
	}
}

func deliveryAttemptStatusLabel(status string) string {
	switch status {
	case "success", "failure", "retry_scheduled", "dry_run":
		return status
	default:
		return "unknown"
	}
}

func deliveryErrorClassLabel(errorClass string) string {
	switch errorClass {
	case "missing_artifact", "connector_timeout", "connector_error", "auth_failed", "rate_limited", "timeout", "unknown":
		return errorClass
	default:
		return "unknown"
	}
}

func deliveryDecisionLabel(decision string) string {
	switch decision {
	case "approved", "rejected":
		return decision
	default:
		return "unknown"
	}
}
