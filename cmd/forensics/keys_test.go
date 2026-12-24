package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	got, err := parseExpiry("90d", now)
	if err != nil || got == nil || !got.Equal(now.AddDate(0, 0, 90)) {
		t.Errorf("90d: got %v err=%v", got, err)
	}
	if got, err := parseExpiry("never", now); err != nil || got != nil {
		t.Errorf("never: got %v err=%v", got, err)
	}
	for _, bad := range []string{"", "0d", "-1d", "90", "3h", "d", "1.5d", "99999999d"} {
		if got, err := parseExpiry(bad, now); err == nil {
			t.Errorf("%q: expected an error, got %v", bad, got)
		}
	}
}

func TestLookUpOverTheAPI(t *testing.T) {
	leaked := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = true }))
	defer elsewhere.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Tokens []string }
		json.NewDecoder(r.Body).Decode(&body)
		switch {
		case r.Header.Get("Authorization") != "Bearer the-key":
			http.Error(w, "API key refused: unknown key", http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/jobs/moved/unmask":
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
		case r.Method != http.MethodPost || r.URL.Path != "/api/v1/jobs/job-a/unmask" || len(body.Tokens) != 2:
			http.Error(w, "unexpected request", http.StatusBadRequest)
		default:
			w.Write([]byte(`{"values":{"ip-private-1":"10.0.0.5"}}`))
		}
	}))
	defer api.Close()

	ctx, tokens := context.Background(), []string{"ip-private-1", "ip-private-2"}
	got, err := lookUpOverAPI(ctx, api.URL+"/", "the-key", "job-a", tokens)
	if err != nil || len(got) != 1 || got["ip-private-1"] != "10.0.0.5" {
		t.Errorf("got %v err=%v", got, err)
	}
	if _, err := lookUpOverAPI(ctx, api.URL, "wrong", "job-a", tokens); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Errorf("expected the reason, got %v", err)
	}
	if _, err := lookUpOverAPI(ctx, api.URL, "the-key", "moved", tokens); err == nil || leaked {
		t.Errorf("a redirect must not carry the key elsewhere, err=%v leaked=%v", err, leaked)
	}
	if _, err := lookUpOverAPI(ctx, api.URL, "the-key", "../../x", tokens); err == nil {
		t.Error("a job ID must stay one path segment")
	}
}
