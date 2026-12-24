package store

import (
	"net"
	"testing"
	"time"

	"wiremind/internal/models"
)

const (
	jobA = "00000000-0000-0000-0000-00000000000a"
	jobB = "00000000-0000-0000-0000-00000000000b"

	// Both captures contain this same conversation, so both produce this flow ID.
	sharedFlowID = "10.0.0.1:50000-93.184.216.34:443-TCP"
)

func captureResult(packets int, domain string) models.EnrichedResult {
	now := time.Now()
	flow := models.Flow{
		FlowID:      sharedFlowID,
		SrcIP:       models.IPAddr(net.ParseIP("10.0.0.1")),
		DstIP:       models.IPAddr(net.ParseIP("93.184.216.34")),
		SrcPort:     50000,
		DstPort:     443,
		Protocol:    "TCP",
		StartTime:   now,
		PacketCount: packets,
	}
	return models.EnrichedResult{
		Flows: []models.EnrichedFlow{{
			FlowID:     sharedFlowID,
			Flow:       flow,
			FlowHealth: &models.FlowHealth{FlowID: sharedFlowID, RSTCount: packets},
		}},
		DNS: []models.EnrichedDNSEvent{{Event: models.DNSEvent{
			FlowID: "dns", Timestamp: now, Questions: []models.DNSQuestion{{Name: domain, Type: "A"}},
		}}},
		TLS:  []models.EnrichedTLSEvent{{Event: models.TLSEvent{FlowID: sharedFlowID, Timestamp: now, SNI: domain}}},
		HTTP: []models.EnrichedHTTPEvent{{Event: models.HTTPEvent{FlowID: "http", Timestamp: now, Host: domain}}},
		ICMP: []models.EnrichedICMPEvent{{Event: models.ICMPEvent{FlowID: "icmp", Timestamp: now, Size: packets}}},
	}
}

func saveTwoCaptures(t *testing.T, store *PostgresStore) {
	t.Helper()
	if err := store.SaveEnrichedResult(jobA, captureResult(5, "a.example")); err != nil {
		t.Fatalf("save job A: %v", err)
	}
	if err := store.SaveEnrichedResult(jobB, captureResult(99, "b.example")); err != nil {
		t.Fatalf("save job B: %v", err)
	}
}

func TestEvidenceIsScopedByJob(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	assertEvidenceIsScopedByJob(t, store)
}

func assertEvidenceIsScopedByJob(t *testing.T, store *PostgresStore) {
	t.Helper()
	saveTwoCaptures(t, store)

	all, err := store.GetFlows(10, "", "", "", "")
	if err != nil {
		t.Fatalf("get all flows: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("each job must keep its own copy of a shared flow, got %d flows", len(all))
	}

	for _, want := range []struct {
		job     string
		packets int
		domain  string
	}{{jobA, 5, "a.example"}, {jobB, 99, "b.example"}} {
		flows, err := store.GetFlows(10, want.job, "", "", "")
		if err != nil {
			t.Fatalf("get flows for %s: %v", want.job, err)
		}
		if len(flows) != 1 {
			t.Fatalf("expected 1 flow for %s, got %d", want.job, len(flows))
		}
		if flows[0].JobID != want.job || flows[0].Flow.PacketCount != want.packets {
			t.Fatalf("flow for %s came from another job: %+v", want.job, flows[0])
		}
		if flows[0].FlowHealth == nil || flows[0].FlowHealth.RSTCount != want.packets {
			t.Fatalf("flow health for %s came from another job: %+v", want.job, flows[0].FlowHealth)
		}

		filtered, err := store.GetFlows(10, want.job, "10.0.0.1", "93.184.216.34", "TCP")
		if err != nil || len(filtered) != 1 || filtered[0].JobID != want.job {
			t.Fatalf("combined job and address filters for %s: flows=%+v err=%v", want.job, filtered, err)
		}

		dns, err := store.GetDNSEvents(10, want.job, "")
		if err != nil || len(dns) != 1 || dns[0].JobID != want.job || dns[0].Event.Questions[0].Name != want.domain {
			t.Fatalf("dns for %s: events=%+v err=%v", want.job, dns, err)
		}
		tls, err := store.GetTLSEvents(10, want.job, "")
		if err != nil || len(tls) != 1 || tls[0].JobID != want.job || tls[0].Event.SNI != want.domain {
			t.Fatalf("tls for %s: events=%+v err=%v", want.job, tls, err)
		}
		http, err := store.GetHTTPEvents(10, want.job, "")
		if err != nil || len(http) != 1 || http[0].JobID != want.job || http[0].Event.Host != want.domain {
			t.Fatalf("http for %s: events=%+v err=%v", want.job, http, err)
		}
		icmp, err := store.GetICMPEvents(10, want.job)
		if err != nil || len(icmp) != 1 || icmp[0].JobID != want.job || icmp[0].Event.Size != want.packets {
			t.Fatalf("icmp for %s: events=%+v err=%v", want.job, icmp, err)
		}
	}
}

func TestSavingTheSameJobTwiceDoesNotDuplicateFlows(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()

	for range 2 {
		if err := store.SaveEnrichedResult(jobA, captureResult(5, "a.example")); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	flows, err := store.GetFlows(10, jobA, "", "", "")
	if err != nil || len(flows) != 1 {
		t.Fatalf("expected 1 flow after a repeated save, got %d err=%v", len(flows), err)
	}
}
