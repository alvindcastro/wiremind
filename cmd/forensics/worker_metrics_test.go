package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wiremind/internal/observability"
)

func TestWorkerServesItsOwnMetrics(t *testing.T) {
	metrics := observability.DefaultMetrics()
	metrics.RecordJobLifecycle(observability.JobCompleted)
	metrics.ObserveParse(observability.ParseStats{Packets: 3, Flows: 1}, 0)
	// The API keeps these. A worker would always report zero, and "no active workers"
	// is an alert.
	metrics.ObserveQueue(observability.QueueStats{})
	metrics.SetDeliveryHITLPending(0)

	srv := newWorkerMetricsServer("127.0.0.1:8766")
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))

	page := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d", w.Code)
	}
	for _, want := range []string{
		`wiremind_jobs_lifecycle_total{event="completed"}`,
		"wiremind_parser_packets_total",
		"wiremind_enrichment_duration_seconds",
		"process_resident_memory_bytes",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the worker's metrics lack %s", want)
		}
	}
	for _, unwanted := range []string{"wiremind_queue_", "wiremind_delivery_"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("the worker reports %s metrics, which only the API knows", unwanted)
		}
	}

	w = httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/jobs", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("GET /api/v1/jobs on the worker = %d, want 404", w.Code)
	}
}

func TestWorkerMetricsListenOnThisMachineByDefault(t *testing.T) {
	if addr := newWorkerMetricsServer("").Addr; addr != "127.0.0.1:8766" {
		t.Fatalf("default address = %q", addr)
	}
}

func TestWorkerMetricsServerStartsAndStops(t *testing.T) {
	addr := freeAddr(t)
	stop := startWorkerMetrics(addr)
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatalf("metrics are not served once startWorkerMetrics returns: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	stop()
	if _, err := net.Dial("tcp", addr); err == nil {
		t.Fatal("the port is still open after stop")
	}
}

// A second worker on the same machine finds the port taken. It must still take jobs.
func TestWorkerRunsWithoutMetricsWhenThePortIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	startWorkerMetrics(taken.Addr().String())()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}
