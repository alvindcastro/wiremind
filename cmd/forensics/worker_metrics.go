package main

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"wiremind/internal/observability"
)

const defaultWorkerMetricsAddr = "127.0.0.1:8766"

func newWorkerMetricsServer(addr string) *http.Server {
	if addr == "" {
		addr = defaultWorkerMetricsAddr
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", observability.DefaultMetrics().WorkerHandler())
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}

// startWorkerMetrics serves /metrics until the returned function is called. A worker is
// still useful without it, so a port that is taken is logged and nothing more.
func startWorkerMetrics(addr string) (stop func()) {
	srv := newWorkerMetricsServer(addr)
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		slog.Warn("worker metrics are not available", "addr", srv.Addr, "err", err)
		return func() {}
	}
	slog.Info("worker metrics listening", "addr", srv.Addr)
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("worker metrics stopped", "err", err)
		}
	}()
	return func() { _ = srv.Close() }
}
