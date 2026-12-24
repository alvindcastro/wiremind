package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"wiremind/internal/models"
)

func TestScanVisitsOneJobInOrderAndCanResume(t *testing.T) {
	st := setupTestDB(t)
	bad := &models.ThreatContext{IsMalicious: true}
	const total = scanBatch + 7 // more than one batch
	for _, job := range []string{"job-a", "job-b"} {
		var res models.EnrichedResult
		for i := range total {
			id := fmt.Sprintf("%s-flow-%04d", job, i)
			res.Flows = append(res.Flows, models.EnrichedFlow{FlowID: id, Flow: models.Flow{FlowID: id, Protocol: "TCP"}})
			res.DNS = append(res.DNS, models.EnrichedDNSEvent{Event: models.DNSEvent{FlowID: id}})
		}
		res.Flows[total-1].DstThreat = bad
		if err := st.SaveEnrichedResult(job, res); err != nil {
			t.Fatal(err)
		}
	}

	var seen []string
	var resumeAt uint
	err := st.ScanFlows(context.Background(), "job-b", 0, func(f models.EnrichedFlow) bool {
		if f.Flow.Protocol != "TCP" {
			t.Fatalf("%s arrived without its flow record", f.FlowID)
		}
		seen = append(seen, f.FlowID)
		if len(seen) == 3 {
			resumeAt = f.ID
		}
		if len(seen) == total && !reflect.DeepEqual(f.ThreatReasons, []string{"dst_ip"}) {
			t.Errorf("expected the reason for the bad flow, got %v", f.ThreatReasons)
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != total || seen[0] != "job-b-flow-0000" || seen[total-1] != fmt.Sprintf("job-b-flow-%04d", total-1) {
		t.Fatalf("expected all %d flows of job-b in order, got %d", total, len(seen))
	}

	var next string
	if err := st.ScanFlows(context.Background(), "job-b", resumeAt, func(f models.EnrichedFlow) bool {
		next = f.FlowID
		return false
	}); err != nil || next != "job-b-flow-0003" {
		t.Fatalf("expected to resume at the fourth flow, got %q err=%v", next, err)
	}

	events := 0
	if err := st.ScanDNS(context.Background(), "job-a", 0, func(e models.EnrichedDNSEvent) bool {
		if e.Event.FlowID == "" {
			t.Fatal("event arrived without its record")
		}
		events++
		return true
	}); err != nil || events != total {
		t.Fatalf("expected %d DNS events, got %d err=%v", total, events, err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := st.ScanFlows(canceled, "job-a", 0, func(models.EnrichedFlow) bool { return true }); !errors.Is(err, context.Canceled) {
		t.Fatalf("a client that went away must stop the scan, got %v", err)
	}
}
