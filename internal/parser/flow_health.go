package parser

import (
	"github.com/google/gopacket/layers"
)

// updateHealth inspects a TCP packet for anomaly indicators and updates
// the FlowHealth record for the given flow.
//
// Detects:
//   - Retransmissions: same sequence number seen more than once on a flow
//   - RST: connection forcibly closed
//   - Zero window: receiver advertises zero receive buffer (backpressure / block)
//   - Duplicate ACKs: same ACK number repeated 3+ times (precursor to fast retransmit)
func (ft *flowTracker) updateHealth(flowID string, tcp *layers.TCP) {
	h := ft.health[flowID]
	if h == nil {
		return
	}

	// RST
	if tcp.RST {
		h.RSTCount++
		h.Blocked = true
		return
	}

	// Zero window — receiver is telling sender to stop
	if tcp.Window == 0 && tcp.ACK {
		h.ZeroWindowCount++
		if h.ZeroWindowCount >= 3 {
			h.Blocked = true
		}
	}

	// Duplicate ACK — repeated empty ACKs for the same acknowledgement number.
	// Data-bearing ACKs commonly reuse ACK numbers during normal bidirectional
	// traffic, so only pure ACK packets are counted here.
	if tcp.ACK && tcp.Ack != 0 && len(tcp.Payload) == 0 {
		seen := ft.ackSeen[flowID]
		if seen != nil {
			if seen[tcp.Ack] > 0 {
				h.DupACKCount++
			}
			seen[tcp.Ack]++
		}
	}

	// Retransmission — sequence number we've already seen on this flow
	if tcp.SYN || tcp.FIN {
		return // SYN/FIN seq tracking not meaningful for retransmit detection
	}
	seq := tcp.Seq
	if seq == 0 {
		return
	}
	seen := ft.seqSeen[flowID]
	if seen[seq] {
		h.Retransmissions++
	} else {
		seen[seq] = true
	}
}
