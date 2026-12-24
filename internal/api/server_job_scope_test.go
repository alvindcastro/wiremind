package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"wiremind/config"
	"wiremind/internal/models"
)

func getJSON(t *testing.T, server *Server, path string, out any) {
	t.Helper()
	w := httptest.NewRecorder()
	server.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: status %d body=%s", path, w.Code, w.Body.String())
	}
	if err := json.NewDecoder(w.Body).Decode(out); err != nil {
		t.Fatalf("GET %s: decode: %v", path, err)
	}
}

func TestEvidenceEndpointsFilterByJobID(t *testing.T) {
	st := setupTestStore(t)
	for _, job := range []string{"job-a", "job-b"} {
		if err := st.SaveEnrichedResult(job, models.EnrichedResult{
			Flows: []models.EnrichedFlow{{FlowID: "shared", Flow: models.Flow{FlowID: "shared"}}},
			DNS:   []models.EnrichedDNSEvent{{Event: models.DNSEvent{FlowID: "shared"}}},
			TLS:   []models.EnrichedTLSEvent{{Event: models.TLSEvent{FlowID: "shared"}}},
			HTTP:  []models.EnrichedHTTPEvent{{Event: models.HTTPEvent{FlowID: "shared"}}},
			ICMP:  []models.EnrichedICMPEvent{{Event: models.ICMPEvent{FlowID: "shared"}}},
		}); err != nil {
			t.Fatalf("save %s: %v", job, err)
		}
	}
	server := NewServer(&config.Config{}, nil, st, nil)

	for _, endpoint := range []string{"flows", "flows/search", "dns", "tls", "http", "icmp"} {
		t.Run(endpoint, func(t *testing.T) {
			var records []struct {
				JobID string `json:"job_id"`
			}
			getJSON(t, server, "/api/v1/"+endpoint+"?job_id=job-b", &records)
			if len(records) != 1 || records[0].JobID != "job-b" {
				t.Fatalf("expected only job-b evidence, got %+v", records)
			}
		})
	}
}

func TestThreatsAndStatsReadStoredEvidence(t *testing.T) {
	st := setupTestStore(t)
	bad := &models.ThreatContext{Indicator: "203.0.113.9", IsMalicious: true}
	for job, threat := range map[string]*models.ThreatContext{"job-a": nil, "job-b": bad} {
		if err := st.SaveEnrichedResult(job, models.EnrichedResult{
			Flows: []models.EnrichedFlow{{FlowID: "shared", Flow: models.Flow{FlowID: "shared"}, DstThreat: threat}},
			DNS:   []models.EnrichedDNSEvent{{Event: models.DNSEvent{FlowID: "shared"}}},
		}); err != nil {
			t.Fatalf("save %s: %v", job, err)
		}
	}
	// As under `forensics serve`: a store, and no in-memory results.
	server := NewServer(&config.Config{}, nil, st, nil)

	var stats map[string]int
	getJSON(t, server, "/api/v1/stats", &stats)
	if stats["flows"] != 2 || stats["dns"] != 2 || stats["tls"] != 0 {
		t.Fatalf("unexpected stats: %v", stats)
	}
	getJSON(t, server, "/api/v1/stats?job_id=job-a", &stats)
	if stats["flows"] != 1 || stats["dns"] != 1 {
		t.Fatalf("unexpected job stats: %v", stats)
	}

	for job, want := range map[string]int{"job-a": 0, "job-b": 1} {
		var threats []models.EnrichedFlow
		getJSON(t, server, "/api/v1/threats?job_id="+job, &threats)
		if len(threats) != want {
			t.Fatalf("%s: expected %d threats, got %d", job, want, len(threats))
		}
		if want == 1 && (len(threats[0].ThreatReasons) != 1 || threats[0].ThreatReasons[0] != "dst_ip") {
			t.Fatalf("threat is missing its reason: %+v", threats[0].ThreatReasons)
		}
	}
}
