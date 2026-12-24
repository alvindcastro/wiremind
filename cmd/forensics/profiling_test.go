package main

import (
	"net/http/httptest"
	"testing"

	"wiremind/config"
)

func TestNewProfilingHTTPServerForWorkerMode(t *testing.T) {
	if srv := newProfilingHTTPServer(config.ProfilingConfig{}); srv != nil {
		t.Fatalf("expected disabled profiling config to return nil server, got %+v", srv)
	}

	srv := newProfilingHTTPServer(config.ProfilingConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:7070",
	})
	if srv == nil {
		t.Fatal("expected enabled profiling config to create server")
	}
	if srv.Addr != "127.0.0.1:7070" {
		t.Fatalf("expected configured profiling listen addr, got %q", srv.Addr)
	}

	req := httptest.NewRequest("GET", "/debug/pprof/", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("expected local pprof request to succeed, got %d body=%s", w.Code, w.Body.String())
	}
}
