package observability

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMetricsRecordO2RuntimeSignals(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("new metrics: %v", err)
	}

	metrics.ObserveAPIRequest("GET", "flows", 200, 25*time.Millisecond)
	metrics.RecordJobLifecycle(JobSubmitted)
	metrics.RecordJobLifecycle(JobClaimed)
	metrics.RecordJobLifecycle(JobStarted)
	metrics.RecordJobLifecycle(JobCompleted)
	metrics.ObserveParse(ParseStats{
		Packets: 12,
		Bytes:   2048,
		Flows:   3,
		Events: map[string]int{
			"dns":  2,
			"tls":  1,
			"http": 1,
			"icmp": 1,
		},
	}, 140*time.Millisecond)
	metrics.ObserveEnrichment(EnrichmentStats{
		Flows: 3,
		Events: map[string]int{
			"dns":  2,
			"tls":  1,
			"http": 1,
			"icmp": 1,
		},
	}, 90*time.Millisecond)
	metrics.ObserveQueue(QueueStats{
		PendingDepth:        7,
		InFlightJobs:        2,
		RetryCount:          1,
		DeadLetterCount:     1,
		OldestJobAgeSeconds: 45,
		ActiveWorkers:       2,
		StaleWorkers:        1,
	})
	metrics.ObserveDependencyLatency("postgres", "ping", "up", 3*time.Millisecond)
	metrics.ObserveDependencyLatency("redis", "ping", "up", 2*time.Millisecond)
	metrics.RecordDependencyError("threatintel", "lookup", "http_5xx")
	metrics.RecordThreatIntelCache(CacheHit)
	metrics.RecordThreatIntelCache(CacheMiss)
	metrics.RecordDeliveryAttempt("slack", "failure", 1200*time.Millisecond)
	metrics.RecordDeliveryAttempt("email", "success", 800*time.Millisecond)
	metrics.RecordDeliveryFailure("slack", "connector_timeout")
	metrics.SetDeliveryHITLPending(2)
	metrics.RecordDeliveryHITLDecision("approved")
	metrics.RecordDeliveryHITLDecision("rejected")

	endStream := metrics.StartSSEStream("job_status")
	metrics.RecordSSEEvent("job_status")
	metrics.RecordSSEError("job_status", "fetch_failed")
	metrics.RecordSSEDisconnect("job_status")
	endStream(SSECompleted)

	expected := `
# HELP wiremind_jobs_lifecycle_total Total Wiremind jobs observed by lifecycle event.
# TYPE wiremind_jobs_lifecycle_total counter
wiremind_jobs_lifecycle_total{event="claimed"} 1
wiremind_jobs_lifecycle_total{event="completed"} 1
wiremind_jobs_lifecycle_total{event="started"} 1
wiremind_jobs_lifecycle_total{event="submitted"} 1
# HELP wiremind_delivery_attempts_total Total report delivery attempts by channel and status.
# TYPE wiremind_delivery_attempts_total counter
wiremind_delivery_attempts_total{channel="email",status="success"} 1
wiremind_delivery_attempts_total{channel="slack",status="failure"} 1
# HELP wiremind_delivery_failures_total Total report delivery failures by channel and low-cardinality error class.
# TYPE wiremind_delivery_failures_total counter
wiremind_delivery_failures_total{channel="slack",error_class="connector_timeout"} 1
# HELP wiremind_delivery_hitl_decisions_total Total HITL delivery decisions by decision.
# TYPE wiremind_delivery_hitl_decisions_total counter
wiremind_delivery_hitl_decisions_total{decision="approved"} 1
wiremind_delivery_hitl_decisions_total{decision="rejected"} 1
# HELP wiremind_delivery_hitl_pending Current delivery records waiting for analyst HITL decision.
# TYPE wiremind_delivery_hitl_pending gauge
wiremind_delivery_hitl_pending 2
# HELP wiremind_parser_bytes_total Total bytes processed by the parser.
# TYPE wiremind_parser_bytes_total counter
wiremind_parser_bytes_total 2048
# HELP wiremind_parser_flows_total Total flows reconstructed by the parser.
# TYPE wiremind_parser_flows_total counter
wiremind_parser_flows_total 3
# HELP wiremind_parser_packets_total Total packets processed by the parser.
# TYPE wiremind_parser_packets_total counter
wiremind_parser_packets_total 12
# HELP wiremind_queue_active_workers Current active worker heartbeat count.
# TYPE wiremind_queue_active_workers gauge
wiremind_queue_active_workers 2
# HELP wiremind_queue_dead_letter_count Current Redis dead-letter job count.
# TYPE wiremind_queue_dead_letter_count gauge
wiremind_queue_dead_letter_count 1
# HELP wiremind_queue_depth Current pending Redis job queue depth.
# TYPE wiremind_queue_depth gauge
wiremind_queue_depth 7
# HELP wiremind_queue_in_flight_jobs Current in-flight job count.
# TYPE wiremind_queue_in_flight_jobs gauge
wiremind_queue_in_flight_jobs 2
# HELP wiremind_queue_oldest_job_age_seconds Age of the oldest pending queued job in seconds.
# TYPE wiremind_queue_oldest_job_age_seconds gauge
wiremind_queue_oldest_job_age_seconds 45
# HELP wiremind_queue_retry_count Current Redis retry job count.
# TYPE wiremind_queue_retry_count gauge
wiremind_queue_retry_count 1
# HELP wiremind_queue_stale_workers Current stale worker heartbeat count.
# TYPE wiremind_queue_stale_workers gauge
wiremind_queue_stale_workers 1
# HELP wiremind_sse_disconnects_total Total SSE stream client disconnects.
# TYPE wiremind_sse_disconnects_total counter
wiremind_sse_disconnects_total{stream="job_status"} 1
# HELP wiremind_sse_errors_total Total SSE stream errors.
# TYPE wiremind_sse_errors_total counter
wiremind_sse_errors_total{error_class="fetch_failed",stream="job_status"} 1
# HELP wiremind_sse_events_total Total SSE events emitted.
# TYPE wiremind_sse_events_total counter
wiremind_sse_events_total{stream="job_status"} 1
# HELP wiremind_sse_streams_active Active SSE streams.
# TYPE wiremind_sse_streams_active gauge
wiremind_sse_streams_active{stream="job_status"} 0
# HELP wiremind_threatintel_cache_events_total Total threat-intel cache hits and misses.
# TYPE wiremind_threatintel_cache_events_total counter
wiremind_threatintel_cache_events_total{result="hit"} 1
wiremind_threatintel_cache_events_total{result="miss"} 1
`
	if err := testutil.GatherAndCompare(reg, strings.NewReader(expected),
		"wiremind_jobs_lifecycle_total",
		"wiremind_delivery_attempts_total",
		"wiremind_delivery_failures_total",
		"wiremind_delivery_hitl_decisions_total",
		"wiremind_delivery_hitl_pending",
		"wiremind_parser_bytes_total",
		"wiremind_parser_flows_total",
		"wiremind_parser_packets_total",
		"wiremind_queue_active_workers",
		"wiremind_queue_dead_letter_count",
		"wiremind_queue_depth",
		"wiremind_queue_in_flight_jobs",
		"wiremind_queue_oldest_job_age_seconds",
		"wiremind_queue_retry_count",
		"wiremind_queue_stale_workers",
		"wiremind_sse_disconnects_total",
		"wiremind_sse_errors_total",
		"wiremind_sse_events_total",
		"wiremind_sse_streams_active",
		"wiremind_threatintel_cache_events_total",
	); err != nil {
		t.Fatalf("unexpected metrics:\n%v", err)
	}

	for _, name := range []string{
		"wiremind_api_request_duration_seconds",
		"wiremind_parser_duration_seconds",
		"wiremind_enrichment_duration_seconds",
		"wiremind_dependency_latency_seconds",
		"wiremind_sse_stream_duration_seconds",
		"wiremind_delivery_duration_seconds",
	} {
		count, err := testutil.GatherAndCount(reg, name)
		if err != nil {
			t.Fatalf("gather %s: %v", name, err)
		}
		if count == 0 {
			t.Fatalf("expected histogram %s to be registered", name)
		}
	}
}

func TestMetricsRejectHighCardinalityLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("new metrics: %v", err)
	}

	metrics.RecordJobLifecycle(JobFailed)
	metrics.ObserveQueue(QueueStats{PendingDepth: 1})
	metrics.RecordSSEEvent("job_status")
	metrics.RecordDeliveryAttempt("slack", "failure", time.Second)
	metrics.RecordDeliveryFailure("slack", "connector_timeout")
	metrics.RecordDeliveryHITLDecision("rejected")

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				switch label.GetName() {
				case "job_id", "workflow_run_id", "artifact_path", "recipient", "slack_user", "jira_key", "s3_key", "confluence_page_id", "ip", "domain", "path", "input_path", "output_path":
					t.Fatalf("metric %s exposes high-cardinality label %q", family.GetName(), label.GetName())
				}
			}
		}
	}
}
