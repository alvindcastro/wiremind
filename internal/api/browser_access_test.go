package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"wiremind/config"
)

// The API has no login, so a web page the user happens to open must not be able
// to read evidence or submit jobs through their browser.
func TestOnlyTheUICanUseTheAPIFromABrowser(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "config", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const refused, ok = http.StatusForbidden, http.StatusOK

	for _, tc := range []struct {
		name, method, host, origin string
		want                       int
		allowOrigin                string
	}{
		{"command line", "GET", "localhost:8765", "", ok, ""},
		{"agents container", "GET", "forensics:8765", "", ok, ""},
		{"by address", "GET", "127.0.0.1:8765", "", ok, ""},
		{"from the Docker host", "GET", "host.docker.internal:8765", "", ok, ""},
		{"UI in development", "GET", "localhost:8765", "http://localhost:5173", ok, "http://localhost:5173"},
		{"UI in Docker, through nginx", "POST", "localhost", "http://localhost:3001", ok, "http://localhost:3001"},
		{"the API's own docs page", "POST", "localhost:8765", "http://localhost:8765", ok, ""},
		{"another site reading", "GET", "localhost:8765", "https://evil.example", refused, ""},
		{"another site submitting a job", "POST", "localhost:8765", "https://evil.example", refused, ""},
		{"another site asking first", "OPTIONS", "localhost:8765", "https://evil.example", refused, ""},
		{"a page with a hidden origin", "POST", "localhost:8765", "null", refused, ""},
		{"another local app", "GET", "localhost:8765", "http://localhost:9999", refused, ""},
		// The site points its own name at 127.0.0.1, so the browser sees one origin.
		{"a site posing as this machine", "GET", "evil.example:8765", "", refused, ""},
		{"a site posing as this machine, posting", "POST", "evil.example:8765", "http://evil.example:8765", refused, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reached := false
			handler := corsMiddleware(cfg.CORS.AllowedOrigins)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
			r := httptest.NewRequest(tc.method, "/api/v1/jobs", nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)

			if w.Code != tc.want || reached != (tc.want == ok) {
				t.Errorf("expected status %d, got %d (handler reached: %v)", tc.want, w.Code, reached)
			}
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != tc.allowOrigin {
				t.Errorf("expected Access-Control-Allow-Origin %q, got %q", tc.allowOrigin, got)
			}
		})
	}
}

func TestAllowedOriginsCanBeChanged(t *testing.T) {
	status := func(allowed []string, host, origin string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		corsMiddleware(allowed)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
		return w.Code
	}
	if got := status([]string{"https://wiremind.example"}, "wiremind.example", "https://wiremind.example"); got != http.StatusOK {
		t.Errorf("a configured origin must also work as the host, got %d", got)
	}
	if got := status([]string{"*"}, "any.example", "https://other.example"); got != http.StatusOK {
		t.Errorf("an explicit * must still allow everything, got %d", got)
	}
	if got := status(nil, "localhost:8765", "https://evil.example"); got != http.StatusForbidden {
		t.Errorf("an empty list must allow no other site, got %d", got)
	}
}
