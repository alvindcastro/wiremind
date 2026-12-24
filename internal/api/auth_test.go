package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"wiremind/config"
	"wiremind/docs"
	"wiremind/internal/apikey"
	"wiremind/internal/observability"
	"wiremind/internal/store"
)

func newKeyServer(t *testing.T, required bool) (*Server, *store.PostgresStore, string) {
	t.Helper()
	server, st, _ := seedMaskedJob(t)
	server.cfg = &config.Config{APIKeysRequired: required}
	jobs, err := st.GetJobs(1)
	if err != nil || len(jobs) == 0 {
		t.Fatalf("expected a job, err=%v", err)
	}
	return server, st, jobs[0].ID
}

func createKey(t *testing.T, st *store.PostgresStore, name string, allow ...apikey.Permission) string {
	t.Helper()
	key, err := st.CreateAPIKey(name, allow, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func call(server *Server, method, path, key, body string) *httptest.ResponseRecorder {
	// The job stream stays open until the client leaves.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	r.Host = "localhost"
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, r)
	return w
}

// The contract names a permission for every operation. Each one must refuse a missing
// key, refuse a key with every other permission, and accept a key with only that one.
func TestEveryOperationNeedsItsPermission(t *testing.T) {
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(docs.OpenAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	server, st, jobID := newKeyServer(t, true)
	only, allBut := map[string]string{}, map[string]string{}
	for _, p := range apikey.All {
		others := slices.DeleteFunc(slices.Clone(apikey.All), func(o apikey.Permission) bool { return o == p })
		only[string(p)] = createKey(t, st, "only-"+string(p), p)
		allBut[string(p)] = createKey(t, st, "all-but-"+string(p), others...)
	}

	documented := map[string]bool{}
	for path, item := range spec.Paths {
		if path == "/health" || path == "/metrics" {
			continue
		}
		for method, node := range item {
			var op struct {
				Permission string `yaml:"x-permission"`
			}
			method = strings.ToUpper(method)
			if !slices.Contains([]string{"GET", "POST", "PATCH", "PUT", "DELETE"}, method) {
				continue
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(err)
			}
			name := method + " /api/v1" + path
			documented[name] = true
			if only[op.Permission] == "" {
				t.Errorf("%s: the contract must name a permission, got %q", name, op.Permission)
				continue
			}
			url := "/api/v1" + strings.NewReplacer("{id}", jobID, "{flow}", "flow-0", "{host}", "ip-private-0").Replace(path)
			if w := call(server, method, url, "", ""); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%s without a key: expected 401, got %d", name, w.Code)
			}
			if w := call(server, method, url, allBut[op.Permission], ""); w.Code != http.StatusForbidden {
				t.Errorf("%s with every permission but %s: expected 403, got %d", name, op.Permission, w.Code)
			}
			if w := call(server, method, url, only[op.Permission], ""); w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
				t.Errorf("%s with %s: got %d %s", name, op.Permission, w.Code, w.Body)
			}
		}
	}
	for _, route := range server.apiRoutes() {
		if !documented[route.pattern] {
			t.Errorf("%s is missing from docs/openapi.yaml", route.pattern)
		}
	}
	if len(documented) != len(server.apiRoutes()) {
		t.Errorf("the contract has %d operations and the server %d", len(documented), len(server.apiRoutes()))
	}
	for _, path := range []string{"/health", "/metrics", "/docs", "/openapi.yaml"} {
		if w := call(server, http.MethodGet, path, "", ""); w.Code != http.StatusOK {
			t.Errorf("%s must stay open, got %d", path, w.Code)
		}
	}
}

func TestARouteWithoutAPermissionCannotStart(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic")
		}
	}()
	(&Server{}).require("", func(http.ResponseWriter, *http.Request) {})
}

// Until keys are required, a request without one works as before. A key that is sent
// always counts, so an AI client's key never opens raw evidence.
func TestKeysAreOptionalUntilRequired(t *testing.T) {
	server, st, jobID := newKeyServer(t, false)
	masked := createKey(t, st, "ai", apikey.Masked)
	_, unknown := apikey.New()

	for _, tc := range []struct {
		name, method, path, key string
		want                    int
	}{
		{"no key", "GET", "/api/v1/flows", "", http.StatusOK},
		{"masked key, masked data", "GET", "/api/v1/masked/jobs", masked, http.StatusOK},
		{"masked key, raw data", "GET", "/api/v1/flows", masked, http.StatusForbidden},
		{"unknown key", "GET", "/api/v1/flows", unknown, http.StatusUnauthorized},
		{"looking up tokens without a key", "POST", "/api/v1/jobs/" + jobID + "/unmask", "", http.StatusUnauthorized},
		{"looking up tokens with a masked key", "POST", "/api/v1/jobs/" + jobID + "/unmask", masked, http.StatusForbidden},
	} {
		if w := call(server, tc.method, tc.path, tc.key, `{"tokens":["x"]}`); w.Code != tc.want {
			t.Errorf("%s: expected %d, got %d", tc.name, tc.want, w.Code)
		}
	}

	r := httptest.NewRequest(http.MethodGet, "/api/v1/flows", nil)
	r.Host = "localhost"
	r.Header.Set("Authorization", masked) // "Bearer" is missing
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("a key in the wrong form must not count as no key, got %d", w.Code)
	}
}

func TestRevokedAndExpiredKeysStopAtOnce(t *testing.T) {
	server, st, _ := newKeyServer(t, true)
	key := createKey(t, st, "sam", apikey.Read)
	if w := call(server, "GET", "/api/v1/flows", key, ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if err := st.RevokeAPIKey("sam"); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Second)
	expired, err := st.CreateAPIKey("old", []apikey.Permission{apikey.Read}, &past)
	if err != nil {
		t.Fatal(err)
	}
	for reason, k := range map[string]string{"revoked": key, "expired": expired} {
		if w := call(server, "GET", "/api/v1/flows", k, ""); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), reason) {
			t.Errorf("%s: got %d %s", reason, w.Code, w.Body)
		}
	}
}

func TestLogNamesTheKeyAndNeverShowsIt(t *testing.T) {
	server, st, _ := newKeyServer(t, true)
	key := createKey(t, st, "sam", apikey.Masked)
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(observability.NewLogHandler(&log, "json", slog.LevelDebug)))
	defer slog.SetDefault(previous)

	call(server, "GET", "/api/v1/masked/jobs", key, "")
	call(server, "GET", "/api/v1/flows", key, "")
	slog.Error("a careless log line", "err", "request failed for "+key)
	if w := call(server, "GET", "/api/v1/masked/jobs?key="+key, "", ""); w.Code != http.StatusBadRequest {
		t.Errorf("a key in a URL must be refused, got %d", w.Code)
	}

	if got := strings.Count(log.String(), `"key_name":"sam"`); got != 2 {
		t.Errorf("expected both requests to name the key, got %d in %s", got, log.String())
	}
	if !strings.Contains(log.String(), `"status":403`) {
		t.Error("expected the refused request in the log")
	}
	if secret := key[len(key)-64:]; strings.Contains(log.String(), secret) {
		t.Errorf("the log shows the key: %s", log.String())
	}
}

func TestHealthHidesDetailsWithoutARealKey(t *testing.T) {
	server, st, _ := newKeyServer(t, true)
	fields := func(server *Server, key string) int {
		var body map[string]any
		w := call(server, "GET", "/health", key, "")
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || body["status"] == nil {
			t.Fatalf("expected a status, got %d %s", w.Code, w.Body)
		}
		return len(body)
	}
	if n := fields(server, ""); n != 1 {
		t.Errorf("without a key: expected only the status, got %d fields", n)
	}
	if n := fields(server, createKey(t, st, "ai", apikey.Masked)); n != 1 {
		t.Errorf("masked key: expected only the status, got %d fields", n)
	}
	if n := fields(server, createKey(t, st, "sam", apikey.Read)); n < 5 {
		t.Errorf("read key: expected details, got %d fields", n)
	}
	server.cfg.APIKeysRequired = false
	if n := fields(server, ""); n < 5 {
		t.Errorf("keys not required: expected details, got %d fields", n)
	}
}

func TestServerRefusesToRequireKeysWithoutADatabase(t *testing.T) {
	server := NewServer(&config.Config{APIKeysRequired: true}, nil, nil, nil)
	if err := server.Start(); err == nil || !strings.Contains(err.Error(), "database") {
		t.Fatalf("expected an error about the database, got %v", err)
	}
}

func TestUnmaskOverTheAPI(t *testing.T) {
	server, st, m := seedMaskedJob(t)
	jobs, _ := st.GetJobs(1)
	key := createKey(t, st, "sam", apikey.Unmask)
	url := "/api/v1/jobs/" + jobs[0].ID + "/unmask"
	token := m.Name("10.0.0.5")

	w := call(server, "POST", url, key, `{"tokens":["`+token+`","ip-private-000000000000"]}`)
	var got struct {
		Values map[string]string `json:"values"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if len(got.Values) != 1 || got.Values[token] != "10.0.0.5" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("got %v, Cache-Control %q", got.Values, w.Header().Get("Cache-Control"))
	}
	lookups, err := st.GetTokenLookups(10)
	if err != nil || len(lookups) != 2 || lookups[0].KeyName != "sam" {
		t.Errorf("expected two lookups by sam, got %+v err=%v", lookups, err)
	}

	many := `{"tokens":["` + strings.Repeat(`a","`, 100) + `a"]}`
	for name, tc := range map[string]struct {
		url, body string
		want      int
	}{
		"no tokens": {url, `{"tokens":[]}`, http.StatusBadRequest}, "not JSON": {url, `x`, http.StatusBadRequest},
		"too many": {url, many, http.StatusBadRequest}, "unknown job": {"/api/v1/jobs/none/unmask", `{"tokens":["a"]}`, http.StatusNotFound},
	} {
		if w := call(server, "POST", tc.url, key, tc.body); w.Code != tc.want {
			t.Errorf("%s: expected %d, got %d", name, tc.want, w.Code)
		}
	}
}

// The WiremindAuthFailureSpike alert reads this metric.
func TestRefusedKeysAreCounted(t *testing.T) {
	server, st, _ := newKeyServer(t, true)
	count := func(reason string) float64 {
		for _, line := range strings.Split(call(server, "GET", "/metrics", "", "").Body.String(), "\n") {
			if value, ok := strings.CutPrefix(line, `wiremind_auth_failures_total{reason="`+reason+`"} `); ok {
				n, err := strconv.ParseFloat(value, 64)
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
		}
		return 0
	}
	missing, refused, forbidden := count("missing_key"), count("refused_key"), count("missing_permission")
	call(server, "GET", "/api/v1/flows", "", "")
	call(server, "GET", "/api/v1/flows", "wrong", "")
	call(server, "GET", "/api/v1/flows", createKey(t, st, "ai", apikey.Masked), "")
	call(server, "GET", "/health", "", "") // open, so not a failure
	if count("missing_key") != missing+1 || count("refused_key") != refused+1 || count("missing_permission") != forbidden+1 {
		t.Errorf("expected one more of each, got %v %v %v", count("missing_key"), count("refused_key"), count("missing_permission"))
	}
}
