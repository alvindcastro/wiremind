package parser

import (
	"testing"

	"github.com/google/gopacket/layers"

	"wiremind/internal/models"
)

func TestFlowHealth_ChargenTCP_RST(t *testing.T) {
	result := parseFixture(t, "chargen-tcp.pcap")

	if len(result.FlowHealth) != 1 {
		t.Fatalf("len(FlowHealth) = %d, want 1", len(result.FlowHealth))
	}

	h := result.FlowHealth[0]

	if h.RSTCount == 0 {
		t.Error("RSTCount = 0, want > 0")
	}
	if !h.Blocked {
		t.Error("Blocked = false, want true (RST seen)")
	}
	if h.FlowID == "" {
		t.Error("FlowID is empty")
	}
}

func TestFlowHealth_ChargenTCP_Retransmissions(t *testing.T) {
	result := parseFixture(t, "chargen-tcp.pcap")

	if len(result.FlowHealth) != 1 {
		t.Fatalf("len(FlowHealth) = %d, want 1", len(result.FlowHealth))
	}

	h := result.FlowHealth[0]

	if h.Retransmissions == 0 {
		t.Error("Retransmissions = 0, want > 0 (chargen-tcp has 2 retransmits)")
	}
}

func TestFlowHealth_FlowID_MatchesFlow(t *testing.T) {
	result := parseFixture(t, "chargen-tcp.pcap")

	if len(result.Flows) != 1 || len(result.FlowHealth) != 1 {
		t.Skip("expected 1 flow and 1 health record")
	}
	if result.Flows[0].FlowID != result.FlowHealth[0].FlowID {
		t.Errorf("FlowID mismatch: flow=%q health=%q",
			result.Flows[0].FlowID, result.FlowHealth[0].FlowID)
	}
}

func TestFlowHealth_DuplicateACKs(t *testing.T) {
	ft := newFlowTracker()
	const flowID = "dup-ack-flow"
	ft.health[flowID] = &models.FlowHealth{FlowID: flowID}
	ft.seqSeen[flowID] = make(map[uint32]bool)
	ft.ackSeen[flowID] = make(map[uint32]int)

	acks := []*layers.TCP{
		{ACK: true, Ack: 100, Seq: 1},
		{ACK: true, Ack: 100, Seq: 2},
		{ACK: true, Ack: 100, Seq: 3},
		{ACK: true, Ack: 100, Seq: 4},
	}
	for _, ack := range acks {
		ft.updateHealth(flowID, ack)
	}

	if got, want := ft.health[flowID].DupACKCount, 3; got != want {
		t.Fatalf("DupACKCount = %d, want %d", got, want)
	}
}

func TestFlowHealth_DataBearingACKsAreNotDuplicateACKs(t *testing.T) {
	ft := newFlowTracker()
	const flowID = "data-ack-flow"
	ft.health[flowID] = &models.FlowHealth{FlowID: flowID}
	ft.seqSeen[flowID] = make(map[uint32]bool)
	ft.ackSeen[flowID] = make(map[uint32]int)

	acks := []*layers.TCP{
		{ACK: true, Ack: 100, Seq: 1, BaseLayer: layers.BaseLayer{Payload: []byte("one")}},
		{ACK: true, Ack: 100, Seq: 2, BaseLayer: layers.BaseLayer{Payload: []byte("two")}},
		{ACK: true, Ack: 100, Seq: 3, BaseLayer: layers.BaseLayer{Payload: []byte("three")}},
	}
	for _, ack := range acks {
		ft.updateHealth(flowID, ack)
	}

	if got := ft.health[flowID].DupACKCount; got != 0 {
		t.Fatalf("DupACKCount = %d, want 0", got)
	}
}
