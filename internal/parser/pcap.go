package parser

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/gopacket"
	"go.opentelemetry.io/otel/attribute"

	"wiremind/config"
	"wiremind/internal/input"
	"wiremind/internal/models"
	"wiremind/internal/observability"
)

// RawStats holds packet-level counters accumulated during a parse run.
type RawStats struct {
	TotalPackets   int            `json:"total_packets"`
	TotalBytes     int64          `json:"total_bytes"`
	StartTime      time.Time      `json:"start_time"`
	EndTime        time.Time      `json:"end_time"`
	Duration       time.Duration  `json:"duration_ns"`
	ProtocolCounts map[string]int `json:"protocol_counts"`
}

// ParseResult is the output of a single parse run — one slice per event type
// plus raw stats. This is what the JSON writer consumes.
type ParseResult struct {
	Meta       input.SourceMeta       `json:"meta"`
	Stats      RawStats               `json:"stats"`
	Flows      []models.Flow          `json:"flows"`
	FlowHealth []models.FlowHealth    `json:"flow_health"`
	DNS        []models.DNSEvent      `json:"dns"`
	TLS        []models.TLSEvent      `json:"tls"`
	HTTP       []models.HTTPEvent     `json:"http"`
	ICMP       []models.ICMPEvent     `json:"icmp"`
	Payloads   map[string][]byte      `json:"-"` // internal only: enrichment
	Timestamps map[string][]time.Time `json:"-"` // internal only: enrichment
}

// Parse reads every packet from src, routes each one through the extractors,
// and returns a fully populated ParseResult.
func Parse(src input.PacketSource, cfg *config.Config) ParseResult {
	return ParseContext(context.Background(), src, cfg)
}

// ParseContext reads every packet from src with trace context attached.
func ParseContext(ctx context.Context, src input.PacketSource, cfg *config.Config) ParseResult {
	parseStarted := time.Now()
	ctx, span := observability.StartSpan(ctx, "parse")
	defer span.End()
	_ = ctx

	result := ParseResult{
		Meta: src.Meta(),
		Stats: RawStats{
			ProtocolCounts: make(map[string]int),
		},
		Payloads:   make(map[string][]byte),
		Timestamps: make(map[string][]time.Time),
	}

	ft := newFlowTracker()
	ha := newHTTPAssembler()
	first := true

	for pkt := range src.Packets() {
		md := pkt.Metadata()

		// --- stats ---------------------------------------------------------
		if first {
			result.Stats.StartTime = md.Timestamp
			first = false
		}
		result.Stats.EndTime = md.Timestamp
		result.Stats.TotalPackets++
		result.Stats.TotalBytes += int64(md.Length)
		trackProtocol(&result.Stats, pkt)

		// --- extractors ----------------------------------------------------
		flowID := ft.update(pkt)
		ha.update(pkt) // feeds TCP segments into stream reassembler

		// --- enrichment sampling -------------------------------------------
		samplePayload(&result, flowID, pkt)
		sampleTimestamp(&result, flowID, pkt)

		if evt := extractDNS(pkt); evt != nil {
			result.DNS = append(result.DNS, *evt)
		}
		if evt := extractTLS(pkt); evt != nil {
			result.TLS = append(result.TLS, *evt)
		}
		if evt := extractICMP(pkt); evt != nil {
			result.ICMP = append(result.ICMP, *evt)
		}
	}

	result.Stats.Duration = result.Stats.EndTime.Sub(result.Stats.StartTime)
	result.Flows, result.FlowHealth = ft.results()
	result.HTTP = ha.flush() // flush reassembled streams → HTTP events
	span.SetAttributes(
		attribute.Int("packet.count", result.Stats.TotalPackets),
		attribute.Int64("packet.bytes", result.Stats.TotalBytes),
		attribute.Int("flow.count", len(result.Flows)),
		attribute.Int("dns.count", len(result.DNS)),
		attribute.Int("tls.count", len(result.TLS)),
		attribute.Int("http.count", len(result.HTTP)),
		attribute.Int("icmp.count", len(result.ICMP)),
	)
	observability.DefaultMetrics().ObserveParse(observability.ParseStats{
		Packets: result.Stats.TotalPackets,
		Bytes:   result.Stats.TotalBytes,
		Flows:   len(result.Flows),
		Events: map[string]int{
			"dns":  len(result.DNS),
			"tls":  len(result.TLS),
			"http": len(result.HTTP),
			"icmp": len(result.ICMP),
		},
		PacketProtocols: result.Stats.ProtocolCounts,
	}, time.Since(parseStarted))

	slog.Info("parse complete",
		"packets", result.Stats.TotalPackets,
		"bytes", result.Stats.TotalBytes,
		"flows", len(result.Flows),
		"dns", len(result.DNS),
		"tls", len(result.TLS),
		"http", len(result.HTTP),
		"icmp", len(result.ICMP),
		"duration", result.Stats.Duration,
	)

	return result
}

const (
	maxPayloadSampleBytes = 4096
	maxTimestampsPerFlow  = 100
)

func samplePayload(result *ParseResult, flowID string, pkt gopacket.Packet) {
	if flowID == "" {
		return
	}
	tl := pkt.TransportLayer()
	if tl == nil {
		return
	}
	payload := tl.LayerPayload()
	if len(payload) == 0 {
		return
	}

	curr := result.Payloads[flowID]
	rem := maxPayloadSampleBytes - len(curr)
	if rem <= 0 {
		return
	}
	if len(payload) > rem {
		payload = payload[:rem]
	}
	result.Payloads[flowID] = append(curr, payload...)
}

func sampleTimestamp(result *ParseResult, flowID string, pkt gopacket.Packet) {
	if flowID == "" {
		return
	}
	ts := pkt.Metadata().Timestamp
	if ts.IsZero() {
		return
	}

	curr := result.Timestamps[flowID]
	if len(curr) >= maxTimestampsPerFlow {
		return
	}
	result.Timestamps[flowID] = append(curr, ts)
}

// trackProtocol increments the protocol counter for a packet.
func trackProtocol(stats *RawStats, pkt gopacket.Packet) {
	if nl := pkt.NetworkLayer(); nl != nil {
		stats.ProtocolCounts[nl.LayerType().String()]++
		return
	}
	// non-IP frames (ARP, etc.)
	if ll := pkt.LinkLayer(); ll != nil {
		stats.ProtocolCounts[ll.LayerType().String()]++
		return
	}
	stats.ProtocolCounts["unknown"]++
}
