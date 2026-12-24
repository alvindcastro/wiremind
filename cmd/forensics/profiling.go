package main

import (
	"log/slog"
	"net/http"

	"wiremind/config"
	"wiremind/internal/api"
)

func newProfilingHTTPServer(cfg config.ProfilingConfig) *http.Server {
	if !cfg.Enabled {
		return nil
	}
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:6060"
	}
	return &http.Server{
		Addr:    addr,
		Handler: api.NewProfilingHandler(cfg),
	}
}

func startProfilingServer(cfg config.ProfilingConfig) func() {
	srv := newProfilingHTTPServer(cfg)
	if srv == nil {
		return func() {}
	}

	go func() {
		slog.Info("profiling server starting", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("profiling server failed", "err", err)
		}
	}()

	return func() {
		if err := srv.Close(); err != nil {
			slog.Warn("profiling server close failed", "err", err)
		}
	}
}
