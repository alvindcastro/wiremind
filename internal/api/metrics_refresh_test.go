package api

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"wiremind/config"
	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/queue"
	"wiremind/internal/store"
)

// countingQueue reports a number of workers that a test can change.
type countingQueue struct {
	MockQueue
	workers atomic.Int64
}

func (q *countingQueue) QueueHealth(ctx context.Context, _ time.Duration) (queue.Health, error) {
	if err := ctx.Err(); err != nil {
		return queue.Health{Redis: queue.ComponentDown, RedisError: err.Error()}, err
	}
	return queue.Health{Redis: queue.ComponentUp, ActiveWorkerCount: int(q.workers.Load())}, nil
}

// newQueueServer has its own metrics, so other tests cannot change the numbers.
func newQueueServer(t *testing.T, q healthQueue) *Server {
	t.Helper()
	metrics, err := observability.NewMetrics(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{OutputDir: t.TempDir()}
	cfg.Redis.Enabled = true
	server := NewServer(cfg, nil, nil, q)
	server.metrics = metrics
	return server
}

func waitForMetric(t *testing.T, server *Server, line string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(call(server, "GET", "/metrics", "", "").Body.String(), "\n"+line+"\n") {
		if time.Now().After(deadline) {
			t.Fatalf("/metrics never showed %q", line)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Prometheus reads only /metrics. An alert must not depend on someone opening /health.
func TestQueueMetricsStayCurrentWithoutHealthCalls(t *testing.T) {
	q := &countingQueue{}
	q.workers.Store(2)
	server := newQueueServer(t, q)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		server.refreshMetrics(ctx, 5*time.Millisecond)
	}()

	waitForMetric(t, server, "wiremind_queue_active_workers 2")
	q.workers.Store(0)
	waitForMetric(t, server, "wiremind_queue_active_workers 0")

	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh did not stop")
	}
}

func TestStartKeepsMetricsCurrent(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	q := &countingQueue{}
	q.workers.Store(3)
	server := newQueueServer(t, q)
	server.cfg.ToolServerPort = free.Addr().(*net.TCPAddr).Port
	free.Close()

	// Start has no way to stop, so it runs until the tests end. It shares nothing with them.
	failed := make(chan error, 1)
	go func() { failed <- server.Start() }()
	waitForMetric(t, server, "wiremind_queue_active_workers 3")
	select {
	case err := <-failed:
		t.Fatalf("Start returned: %v", err)
	default:
	}
}

// The count is kept in the database, so it must survive a restart of the API.
func TestPendingDeliveriesAreCountedAfterARestart(t *testing.T) {
	server := newQueueServer(t, &countingQueue{})
	_, server.store, _ = seedMaskedJob(t)
	if err := server.store.SaveDeliveryState(&models.DeliveryState{JobID: "job-1", Status: models.DeliveryStatusPendingHITL}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server.refreshMetrics(ctx, time.Hour)
	waitForMetric(t, server, "wiremind_delivery_hitl_pending 1")
}

// forensics serve goes on without a queue when Redis does not answer at startup.
func TestAPIWorksWhenRedisWasDownAtStartup(t *testing.T) {
	var q *queue.RedisQueue
	server := newQueueServer(t, q)

	if w := call(server, "GET", "/health", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"redis":"not_initialized"`) {
		t.Errorf("GET /health = %d %s", w.Code, w.Body)
	}
	if w := call(server, "POST", "/api/v1/jobs", "", `{"input_path":"a.pcap"}`); w.Code != http.StatusNotImplemented {
		t.Errorf("POST /api/v1/jobs = %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server.refreshMetrics(ctx, time.Hour) // must not panic: nothing would catch it
}

// A frozen database must not use up the time for Redis. The workers would then look gone.
func TestSlowPostgresDoesNotHideTheWorkers(t *testing.T) {
	q := &countingQueue{}
	q.workers.Store(2)
	server := newQueueServer(t, q)
	server.cfg.Postgres.Enabled = true
	server.checkTimeout = 50 * time.Millisecond
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	server.store = store.NewTestStore(db)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// With its only connection in use, the database does not answer.
	sqlDB.SetMaxOpenConns(1)
	busy, err := sqlDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	health := server.checkHealth(context.Background())
	if health.Postgres != ComponentDown {
		t.Errorf("postgres = %s, want down", health.Postgres)
	}
	if health.Redis != ComponentUp || health.ActiveWorkerCount != 2 {
		t.Errorf("redis = %s with %d workers, want up with 2", health.Redis, health.ActiveWorkerCount)
	}
}
