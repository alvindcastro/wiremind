package api

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/http/pprof"

	"wiremind/config"
)

const profilingTokenHeader = "X-Profiling-Token"

func (s *Server) registerPprofRoutes(mux *http.ServeMux) {
	if s == nil || s.cfg == nil || !s.cfg.Profiling.Enabled {
		return
	}
	registerPprofRoutes(mux, s.cfg.Profiling)
}

func NewProfilingHandler(cfg config.ProfilingConfig) http.Handler {
	mux := http.NewServeMux()
	if cfg.Enabled {
		registerPprofRoutes(mux, cfg)
	}
	return mux
}

func registerPprofRoutes(mux *http.ServeMux, cfg config.ProfilingConfig) {
	mux.HandleFunc("GET /debug/pprof/", pprofGate(cfg, pprof.Index))
	mux.HandleFunc("GET /debug/pprof/{profile}", pprofGate(cfg, pprof.Index))
	mux.HandleFunc("GET /debug/pprof/cmdline", pprofGate(cfg, pprof.Cmdline))
	mux.HandleFunc("GET /debug/pprof/profile", pprofGate(cfg, pprof.Profile))
	mux.HandleFunc("GET /debug/pprof/symbol", pprofGate(cfg, pprof.Symbol))
	mux.HandleFunc("POST /debug/pprof/symbol", pprofGate(cfg, pprof.Symbol))
	mux.HandleFunc("GET /debug/pprof/trace", pprofGate(cfg, pprof.Trace))
}

func pprofGate(cfg config.ProfilingConfig, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isLoopbackRequest(r) || hasProfilingAdminToken(cfg, r) {
			next(w, r)
			return
		}
		http.Error(w, "profiling forbidden", http.StatusForbidden)
	}
}

func hasProfilingAdminToken(cfg config.ProfilingConfig, r *http.Request) bool {
	if cfg.AdminToken == "" {
		return false
	}
	got := r.Header.Get(profilingTokenHeader)
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(cfg.AdminToken)) == 1
}

func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
