package enrichment

import (
	"context"
	"net"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"wiremind/config"
	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/parser"
)

// Pipeline coordinates all enrichers to transform a ParseResult into
// enriched event slices.
type Pipeline struct {
	cfg         *config.Config
	GeoIP       *GeoIPEnricher
	IOC         *IOCMatcher
	ThreatIntel *ThreatIntelClient
}

// NewPipeline initialises all enrichers based on the provided configuration.
func NewPipeline(cfg *config.Config) (*Pipeline, error) {
	p := &Pipeline{cfg: cfg}

	// 1. GeoIP
	if cfg.GeoIP.CityDBPath != "" || cfg.GeoIP.ASNDBPath != "" {
		gi, err := NewGeoIPEnricher(cfg.GeoIP.CityDBPath, cfg.GeoIP.ASNDBPath)
		if err == nil {
			p.GeoIP = gi
		}
	}

	// 2. IOC Matcher
	p.IOC = NewIOCMatcher()
	for _, src := range cfg.IOC.Sources {
		p.IOC.LoadFile(src.Path, src.Source, models.IOCType(src.Type), models.IOCSeverity(src.Severity))
	}

	// 3. Threat Intel
	timeout := time.Duration(cfg.ThreatIntel.HTTPTimeoutSec) * time.Second
	cacheTTL := time.Duration(cfg.ThreatIntel.CacheTTLMinutes) * time.Minute
	p.ThreatIntel = NewThreatIntelClient(timeout, cacheTTL)

	return p, nil
}

// Enrich runs all flows and events through the enrichment suite.
func (p *Pipeline) Enrich(res parser.ParseResult) models.EnrichedResult {
	return p.EnrichContext(context.Background(), res)
}

// EnrichContext runs all flows and events through the enrichment suite with trace context.
func (p *Pipeline) EnrichContext(ctx context.Context, res parser.ParseResult) models.EnrichedResult {
	ctx, span := observability.StartSpan(ctx, "enrich")
	defer span.End()

	start := time.Now()
	out := models.EnrichedResult{}
	defer func() {
		span.SetAttributes(
			attribute.Int("flow.count", len(out.Flows)),
			attribute.Int("dns.count", len(out.DNS)),
			attribute.Int("tls.count", len(out.TLS)),
			attribute.Int("http.count", len(out.HTTP)),
			attribute.Int("icmp.count", len(out.ICMP)),
		)
		observability.DefaultMetrics().ObserveEnrichment(observability.EnrichmentStats{
			Flows: len(out.Flows),
			Events: map[string]int{
				"dns":  len(out.DNS),
				"tls":  len(out.TLS),
				"http": len(out.HTTP),
				"icmp": len(out.ICMP),
			},
		}, time.Since(start))
	}()

	// --- 1. Flows (GeoIP + IOC + ThreatIntel + Entropy + Beacon) ---
	entropy := NewEntropyScorer(0)
	beacon := NewBeaconDetector(0, 0, 0)

	// Feed samples collected during parse
	for id, data := range res.Payloads {
		entropy.Update(id, data)
	}
	for id, ts := range res.Timestamps {
		for _, t := range ts {
			beacon.Update(id, t)
		}
	}

	for _, f := range res.Flows {
		ef := models.EnrichedFlow{
			FlowID:       f.FlowID,
			Flow:         f,
			SrcThreat:    p.enrichIndicator(ctx, f.SrcIP.String()),
			DstThreat:    p.enrichIndicator(ctx, f.DstIP.String()),
			EntropyScore: entropy.Score(f.FlowID),
			IsBeacon:     false,
		}

		br := beacon.Analyze(f.FlowID)
		ef.IsBeacon = br.IsBeacon
		ef.BeaconInterval = br.Interval
		ef.BeaconJitter = br.Jitter

		out.Flows = append(out.Flows, ef)
	}

	// --- 2. DNS (IOC on domains) ---
	for _, e := range res.DNS {
		ee := models.EnrichedDNSEvent{Event: e}
		for _, q := range e.Questions {
			if tc := p.enrichIndicator(ctx, q.Name); tc != nil {
				ee.DomainThreats = append(ee.DomainThreats, *tc)
			}
		}
		out.DNS = append(out.DNS, ee)
	}

	// --- 3. TLS (SNI Threat) ---
	for _, e := range res.TLS {
		out.TLS = append(out.TLS, models.EnrichedTLSEvent{
			Event:     e,
			SNIThreat: p.enrichIndicator(ctx, e.SNI),
		})
	}

	// --- 4. HTTP (Host Threat) ---
	for _, e := range res.HTTP {
		out.HTTP = append(out.HTTP, models.EnrichedHTTPEvent{
			Event:      e,
			HostThreat: p.enrichIndicator(ctx, e.Host),
		})
	}

	// --- 5. ICMP (Src/Dst Threat) ---
	for _, e := range res.ICMP {
		out.ICMP = append(out.ICMP, models.EnrichedICMPEvent{
			Event:     e,
			SrcThreat: p.enrichIndicator(ctx, e.SrcIP.String()),
			DstThreat: p.enrichIndicator(ctx, e.DstIP.String()),
		})
	}

	return out
}

func (p *Pipeline) enrichIndicator(ctx context.Context, val string) *models.ThreatContext {
	if val == "" {
		return nil
	}

	tc := &models.ThreatContext{Indicator: val}
	ip := net.ParseIP(val)

	// 1. GeoIP (only for IPs)
	if ip != nil && p.GeoIP != nil {
		tc.Geo = p.GeoIP.Lookup(ip)
	}

	// 2. IOC Matches
	if ip != nil {
		tc.IOCMatches = p.IOC.MatchIP(ip)
	} else {
		tc.IOCMatches = p.IOC.MatchDomain(val)
	}

	// 3. External Threat Intel (for IPs or domains)
	// We only query if the indicator isn't local-only (private IP)
	if ip == nil || !isPrivateIP(ip) {
		tc.ThreatIntel = p.ThreatIntel.LookupContext(ctx, val)
	}

	// 4. Final Verdict
	tc.IsMalicious = len(tc.IOCMatches) > 0
	for _, ti := range tc.ThreatIntel {
		if ti.Malicious {
			tc.IsMalicious = true
		}
	}

	// Threat Score synthesis (naive placeholder)
	if tc.IsMalicious {
		tc.ThreatScore = 100
	}

	return tc
}

func (p *Pipeline) Close() {
	if p.GeoIP != nil {
		p.GeoIP.Close()
	}
}

// AddIOCMatch lets API handlers inject manually managed indicators without
// importing the enrichment package into the API test boundary.
func (p *Pipeline) AddIOCMatch(indicator string, source string, iocType models.IOCType, severity models.IOCSeverity) {
	if p.IOC == nil {
		return
	}
	p.IOC.AddMatch(indicator, source, iocType, severity)
}
