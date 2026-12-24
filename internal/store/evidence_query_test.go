package store

import (
	"slices"
	"testing"

	"wiremind/internal/models"
)

func TestDNSQueryMatchesQuestionNames(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	assertDNSQueryMatchesQuestionNames(t, store)
}

func assertDNSQueryMatchesQuestionNames(t *testing.T, store *PostgresStore) {
	t.Helper()
	question := func(name string) models.EnrichedDNSEvent {
		return models.EnrichedDNSEvent{Event: models.DNSEvent{Questions: []models.DNSQuestion{{Name: name, Type: "A"}}}}
	}
	res := models.EnrichedResult{DNS: []models.EnrichedDNSEvent{
		question("Login.Evil.example"),
		question("_ldap._tcp.corp.example"),
		question("nul\x00byte.example"), // hostile name; must not break the query
		{Event: models.DNSEvent{}},      // no questions
	}}
	if err := store.SaveEnrichedResult(jobA, res); err != nil {
		t.Fatalf("save: %v", err)
	}

	for query, want := range map[string]int{
		"evil":           1,
		"EVIL.EXAMPLE":   1,
		"_ldap":          1,
		".example":       3,
		"absent.example": 0,
		"type":           0, // a JSON key, not a queried name
		"name":           0,
	} {
		events, err := store.GetDNSEvents(10, jobA, query)
		if err != nil {
			t.Fatalf("query %q: %v", query, err)
		}
		if len(events) != want {
			t.Errorf("query %q: expected %d events, got %d", query, want, len(events))
		}
	}
}

func TestThreatsAreExplainedAndExcludeEncryptedTraffic(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	assertThreatsAreExplained(t, store)
}

func assertThreatsAreExplained(t *testing.T, store *PostgresStore) {
	t.Helper()
	bad := &models.ThreatContext{Indicator: "bad", IsMalicious: true, ThreatScore: 100}
	clean := &models.ThreatContext{Indicator: `"is_malicious":true`} // hostile text, not a verdict
	flow := func(id string) models.EnrichedFlow {
		return models.EnrichedFlow{FlowID: id, Flow: models.Flow{FlowID: id}, SrcThreat: clean, DstThreat: clean}
	}

	badSource, badDest, beacon, encrypted := flow("bad-src"), flow("bad-dst"), flow("beacon"), flow("https")
	badSource.SrcThreat = bad
	badDest.DstThreat = bad
	badDest.IsBeacon = true
	beacon.IsBeacon = true
	encrypted.EntropyScore = 7.9

	res := models.EnrichedResult{
		Flows: []models.EnrichedFlow{beacon, badSource, badDest, encrypted, flow("dns"), flow("tls"), flow("http"), flow("clean")},
		DNS: []models.EnrichedDNSEvent{
			{Event: models.DNSEvent{FlowID: "dns"}, DomainThreats: []models.ThreatContext{*clean, *bad}},
			{Event: models.DNSEvent{FlowID: "clean"}, DomainThreats: []models.ThreatContext{*clean}},
		},
		TLS:  []models.EnrichedTLSEvent{{Event: models.TLSEvent{FlowID: "tls"}, SNIThreat: bad}},
		HTTP: []models.EnrichedHTTPEvent{{Event: models.HTTPEvent{FlowID: "http"}, HostThreat: bad}},
	}
	if err := store.SaveEnrichedResult(jobA, res); err != nil {
		t.Fatalf("save job A: %v", err)
	}
	// Job B has the same flow IDs but nothing malicious.
	if err := store.SaveEnrichedResult(jobB, models.EnrichedResult{Flows: []models.EnrichedFlow{flow("tls"), flow("dns")}}); err != nil {
		t.Fatalf("save job B: %v", err)
	}

	want := map[string][]string{
		"bad-src": {"src_ip"},
		"bad-dst": {"dst_ip", "beacon"},
		"beacon":  {"beacon"},
		"dns":     {"dns_query"},
		"tls":     {"tls_sni"},
		"http":    {"http_host"},
	}
	for _, scope := range []string{jobA, ""} {
		threats, err := store.GetThreats(20, scope)
		if err != nil {
			t.Fatalf("get threats: %v", err)
		}
		got := map[string][]string{}
		for _, threat := range threats {
			if threat.JobID != jobA {
				t.Errorf("job B has no threats, got %s", threat.FlowID)
			}
			got[threat.FlowID] = threat.ThreatReasons
		}
		if len(threats) != len(want) {
			t.Errorf("scope %q: expected %d threats, got %v", scope, len(want), got)
		}
		for id, reasons := range want {
			if !slices.Equal(got[id], reasons) {
				t.Errorf("scope %q flow %s: expected reasons %v, got %v", scope, id, reasons, got[id])
			}
		}
		if last := threats[len(threats)-1]; last.FlowID != "beacon" {
			t.Errorf("known-bad matches must sort before beacon-only flows, last was %s", last.FlowID)
		}
	}

	none, err := store.GetThreats(20, jobB)
	if err != nil || len(none) != 0 {
		t.Fatalf("expected no threats for job B, got %d err=%v", len(none), err)
	}
}

func TestCountEvidence(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	saveTwoCaptures(t, store)

	for scope, want := range map[string]int64{jobA: 1, "": 2, "missing": 0} {
		counts, err := store.CountEvidence(scope)
		if err != nil {
			t.Fatalf("count %q: %v", scope, err)
		}
		if counts != (models.EvidenceCounts{Flows: want, DNS: want, TLS: want, HTTP: want, ICMP: want}) {
			t.Errorf("scope %q: expected %d of each, got %+v", scope, want, counts)
		}
	}
}
