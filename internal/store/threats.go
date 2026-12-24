package store

import (
	"fmt"
	"strings"

	"wiremind/internal/models"
)

// isMalicious matches a stored threat-context column whose verdict is
// malicious. Quotes inside captured text are escaped in JSON, so packet content
// cannot imitate the verdict.
func isMalicious(column string) string {
	return column + ` LIKE '%"is_malicious":true%'`
}

// domainEvidence lists the protocol tables whose events can tie a flow to a
// known-bad domain.
var domainEvidence = []struct{ reason, enriched, events, threat string }{
	{"dns_query", "enriched_dns_events", "dns_events", "domain_threats"},
	{"tls_sni", "enriched_tls_events", "tls_events", "sni_threat"},
	{"http_host", "enriched_http_events", "http_events", "host_threat"},
}

type flowKey struct{ JobID, FlowID string }

// GetThreats returns flows tied to a known-bad IP or domain, or flagged as
// beacons, each with its reasons. Known-bad matches come first.
//
// High entropy alone is not a threat: encrypted protocols such as TLS, Kerberos,
// and SMB always have it.
func (s *PostgresStore) GetThreats(limit int, jobID string) ([]models.EnrichedFlow, error) {
	knownBad := []string{isMalicious("src_threat"), isMalicious("dst_threat")}
	for _, d := range domainEvidence {
		knownBad = append(knownBad, fmt.Sprintf(`EXISTS (
			SELECT 1 FROM %s e JOIN %s ev ON ev.id = e.event_id
			WHERE e.job_id = enriched_flows.job_id AND ev.flow_id = enriched_flows.flow_id
			AND e.deleted_at IS NULL AND %s)`, d.enriched, d.events, isMalicious("e."+d.threat)))
	}
	knownBadSQL := "(" + strings.Join(knownBad, " OR ") + ")"

	query := s.db.Preload("Flow").Preload("FlowHealth").
		Where("(is_beacon = ? OR "+knownBadSQL+")", true)
	if jobID != "" {
		query = query.Where("job_id = ?", jobID)
	}

	var flows []models.EnrichedFlow
	err := query.
		Order("CASE WHEN " + knownBadSQL + " THEN 0 ELSE 1 END, created_at DESC, id DESC").
		Limit(limit).Find(&flows).Error
	if err != nil {
		return nil, err
	}
	return flows, s.addThreatReasons(flows)
}

func (s *PostgresStore) addThreatReasons(flows []models.EnrichedFlow) error {
	if len(flows) == 0 {
		return nil
	}
	flowIDs := make([]string, len(flows))
	for i, flow := range flows {
		flowIDs[i] = flow.FlowID
	}

	domainReasons := map[flowKey][]string{}
	for _, d := range domainEvidence {
		var keys []flowKey
		err := s.db.Table(d.enriched+" e").
			Select("DISTINCT e.job_id, ev.flow_id").
			Joins("JOIN "+d.events+" ev ON ev.id = e.event_id").
			Where("e.deleted_at IS NULL AND "+isMalicious("e."+d.threat)).
			Where("ev.flow_id IN ?", flowIDs).
			Scan(&keys).Error
		if err != nil {
			return err
		}
		for _, key := range keys {
			domainReasons[key] = append(domainReasons[key], d.reason)
		}
	}

	for i := range flows {
		flow := &flows[i]
		if flow.SrcThreat != nil && flow.SrcThreat.IsMalicious {
			flow.ThreatReasons = append(flow.ThreatReasons, "src_ip")
		}
		if flow.DstThreat != nil && flow.DstThreat.IsMalicious {
			flow.ThreatReasons = append(flow.ThreatReasons, "dst_ip")
		}
		flow.ThreatReasons = append(flow.ThreatReasons, domainReasons[flowKey{flow.JobID, flow.FlowID}]...)
		if flow.IsBeacon {
			flow.ThreatReasons = append(flow.ThreatReasons, "beacon")
		}
	}
	return nil
}

// CountEvidence counts stored records, for one job or for all jobs when jobID
// is empty.
func (s *PostgresStore) CountEvidence(jobID string) (models.EvidenceCounts, error) {
	var counts models.EvidenceCounts
	for _, c := range []struct {
		model any
		count *int64
	}{
		{&models.EnrichedFlow{}, &counts.Flows},
		{&models.EnrichedDNSEvent{}, &counts.DNS},
		{&models.EnrichedTLSEvent{}, &counts.TLS},
		{&models.EnrichedHTTPEvent{}, &counts.HTTP},
		{&models.EnrichedICMPEvent{}, &counts.ICMP},
	} {
		query := s.db.Model(c.model)
		if jobID != "" {
			query = query.Where("job_id = ?", jobID)
		}
		if err := query.Count(c.count).Error; err != nil {
			return counts, err
		}
	}
	return counts, nil
}
