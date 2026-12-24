package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wiremind/config"
	"wiremind/internal/models"
)

func postFindings(server *Server, jobID, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	server.routes().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/jobs/"+jobID+"/findings", strings.NewReader(body)))
	return w
}

func TestFindingsRoundTrip(t *testing.T) {
	st := setupTestStore(t)
	if err := st.SaveJob(&models.Job{ID: "job-a", Status: models.JobCompleted}); err != nil {
		t.Fatal(err)
	}
	server := NewServer(&config.Config{}, nil, st, nil)

	var got models.JobFindings
	getJSON(t, server, "/api/v1/jobs/job-a/findings", &got)
	if got.JobID != "job-a" || got.Latest != nil {
		t.Fatalf("a job nobody analyzed must have no run, got %+v", got)
	}

	// An analysis that found nothing is a result, and differs from no analysis.
	if w := postFindings(server, "job-a", `{"run_id":"run-1","findings":[],"summary":"clean"}`); w.Code != http.StatusCreated {
		t.Fatalf("status %d body=%s", w.Code, w.Body.String())
	}
	getJSON(t, server, "/api/v1/jobs/job-a/findings", &got)
	if got.Latest == nil || got.Latest.Findings == nil || len(got.Latest.Findings) != 0 || got.Latest.Summary != "clean" {
		t.Fatalf("expected an empty finished run, got %+v", got.Latest)
	}

	w := postFindings(server, "job-a", `{"run_id":"run-2","summary":"s","attack_chain":{"nodes":[]},"findings":[{
		"finding_id":"f1","agent":"TLSAgent","type":"TLS_WEAK_CIPHER","severity":"HIGH","confidence":0.9,
		"description":"d","timestamp":"2024-07-30T12:00:00Z","flow_id":"flow","sni":"example.com",
		"mitre_refs":[{"technique_id":"T1573.001"}],"tool_trace":{"tool_calls":1}}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d body=%s", w.Code, w.Body.String())
	}
	got = models.JobFindings{}
	getJSON(t, server, "/api/v1/jobs/job-a/findings", &got)
	if got.Latest == nil || got.Latest.RunID != "run-2" || len(got.Latest.Findings) != 1 {
		t.Fatalf("expected the newest run, got %+v", got.Latest)
	}
	f := got.Latest.Findings[0]
	if f.FlowID != "flow" || f.SNI != "example.com" || f.Timestamp.IsZero() || len(f.MITRERefs) != 1 {
		t.Fatalf("finding lost its evidence: %+v", f)
	}
}

func TestInvalidFindingsAreRejected(t *testing.T) {
	st := setupTestStore(t)
	if err := st.SaveJob(&models.Job{ID: "job-a", Status: models.JobCompleted}); err != nil {
		t.Fatal(err)
	}
	server := NewServer(&config.Config{}, nil, st, nil)

	finding := func(fields string) string {
		return `{"run_id":"r","findings":[{"finding_id":"f","agent":"DNSAgent","type":"DNS_X","severity":"LOW","confidence":0.5` + fields + `}]}`
	}
	if w := postFindings(server, "job-a", finding("")); w.Code != http.StatusCreated {
		t.Fatalf("the base finding must be valid: %d %s", w.Code, w.Body.String())
	}
	for name, body := range map[string]string{
		"not json":         `{`,
		"no run id":        `{"findings":[]}`,
		"no findings":      `{"run_id":"r"}`,
		"unknown severity": finding(`,"severity":"SCARY"`),
		"bad confidence":   finding(`,"confidence":7`),
		"free text type":   finding(`,"type":"see mail.example.com"`),
		"free text agent":  finding(`,"agent":"mail.example.com"`),
		"free text mitre":  finding(`,"mitre_refs":[{"technique_id":"mail.example.com"}]`),
		"free text cipher": finding(`,"cipher":"RC4 for mail.example.com"`),
	} {
		if w := postFindings(server, "job-a", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d %s", name, w.Code, w.Body.String())
		}
	}
	if w := postFindings(server, "missing", finding("")); w.Code != http.StatusNotFound {
		t.Errorf("unknown job: expected 404, got %d", w.Code)
	}
}
