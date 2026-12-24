package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"gorm.io/gorm"

	"wiremind/internal/apikey"
	"wiremind/internal/store"
)

const maxUnmaskTokens = 100

// caller is filled in while a request is handled, so that the access log, which wraps
// everything else, can say whose key was used.
type caller struct{ keyID, keyName string }

type callerContextKey struct{}

func callerOf(ctx context.Context) *caller {
	if c, ok := ctx.Value(callerContextKey{}).(*caller); ok {
		return c
	}
	return &caller{}
}

// require lets a request through only with a key that has the permission. Without
// api_keys_required, a request that sends no key at all also gets through.
func (s *Server) require(permission apikey.Permission, next http.HandlerFunc) http.HandlerFunc {
	if permission == "" {
		panic("api: every route must name a permission")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if status, message := s.authorize(r, permission); status != http.StatusOK {
			switch {
			case status == http.StatusForbidden:
				s.metrics.RecordAuthFailure("missing_permission")
			case status == http.StatusUnauthorized && r.Header.Get("Authorization") == "":
				s.metrics.RecordAuthFailure("missing_key")
			case status != http.StatusServiceUnavailable:
				s.metrics.RecordAuthFailure("refused_key")
			}
			if status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			http.Error(w, message, status)
			return
		}
		next(w, r)
	}
}

func (s *Server) authorize(r *http.Request, permission apikey.Permission) (status int, message string) {
	if apikey.InText(r.URL.RawQuery) {
		return http.StatusBadRequest, "do not put a key in a URL, because URLs are logged. Revoke this key and send the new one as \"Authorization: Bearer <key>\""
	}
	header := r.Header.Get("Authorization")
	if header == "" {
		// Looking up tokens undoes the masking, so it always needs a key.
		if s.cfg.APIKeysRequired || permission == apikey.Unmask {
			return http.StatusUnauthorized, "an API key is required. Send it as \"Authorization: Bearer <key>\""
		}
		return http.StatusOK, ""
	}
	if s.store == nil {
		return http.StatusServiceUnavailable, "API keys need the database, and it is not enabled"
	}
	scheme, sent, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return http.StatusUnauthorized, "send the API key as \"Authorization: Bearer <key>\""
	}

	key, err := s.store.CheckAPIKey(r.Context(), strings.TrimSpace(sent))
	if key != nil {
		c := callerOf(r.Context())
		c.keyID, c.keyName = key.ID, key.Name
	}
	switch {
	case errors.Is(err, store.ErrKeyRefused):
		return http.StatusUnauthorized, err.Error()
	case err != nil:
		slog.Error("api key could not be checked", "err", err)
		return http.StatusServiceUnavailable, "the API key could not be checked"
	case !slices.Contains(key.Permissions, permission):
		return http.StatusForbidden, fmt.Sprintf("this key does not have the %q permission", permission)
	}
	return http.StatusOK, ""
}

// handleUnmask returns the real values behind masked tokens. It must never become an
// MCP tool, because a model could then undo the masking.
func (s *Server) handleUnmask(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}
	var req struct {
		Tokens []string `json:"tokens"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if len(req.Tokens) == 0 || len(req.Tokens) > maxUnmaskTokens {
		http.Error(w, fmt.Sprintf("send 1 to %d tokens", maxUnmaskTokens), http.StatusBadRequest)
		return
	}
	jobID := r.PathValue("id")
	if _, err := s.store.GetJob(jobID); errors.Is(err, gorm.ErrRecordNotFound) {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	values, err := s.store.LookUpTokens(r.Context(), jobID, req.Tokens, callerOf(r.Context()).keyName)
	if err != nil {
		slog.Error("token lookup failed", "job_id", jobID, "err", err)
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, map[string]any{"values": values})
}
