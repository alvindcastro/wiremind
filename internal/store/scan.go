package store

import (
	"context"

	"gorm.io/gorm"

	"wiremind/internal/models"
)

const scanBatch = 500

// ScanFlows passes the flows of one job to visit, in the order they were stored,
// starting after the row with ID after. Each flow has its ThreatReasons. It stops
// when visit returns false.
//
// Flows are loaded in batches, so a large job does not have to fit in memory.
func (s *PostgresStore) ScanFlows(ctx context.Context, jobID string, after uint, visit func(models.EnrichedFlow) bool) error {
	return scan(ctx, s.db.Preload("Flow").Preload("FlowHealth"), jobID, after,
		func(f models.EnrichedFlow) uint { return f.ID }, s.addThreatReasons, visit)
}

// ScanDNS is ScanFlows for DNS events. The other Scan methods work the same way.
func (s *PostgresStore) ScanDNS(ctx context.Context, jobID string, after uint, visit func(models.EnrichedDNSEvent) bool) error {
	return scan(ctx, s.db.Preload("Event"), jobID, after, func(e models.EnrichedDNSEvent) uint { return e.ID }, nil, visit)
}

func (s *PostgresStore) ScanTLS(ctx context.Context, jobID string, after uint, visit func(models.EnrichedTLSEvent) bool) error {
	return scan(ctx, s.db.Preload("Event"), jobID, after, func(e models.EnrichedTLSEvent) uint { return e.ID }, nil, visit)
}

func (s *PostgresStore) ScanHTTP(ctx context.Context, jobID string, after uint, visit func(models.EnrichedHTTPEvent) bool) error {
	return scan(ctx, s.db.Preload("Event"), jobID, after, func(e models.EnrichedHTTPEvent) uint { return e.ID }, nil, visit)
}

func (s *PostgresStore) ScanICMP(ctx context.Context, jobID string, after uint, visit func(models.EnrichedICMPEvent) bool) error {
	return scan(ctx, s.db.Preload("Event"), jobID, after, func(e models.EnrichedICMPEvent) uint { return e.ID }, nil, visit)
}

func scan[T any](ctx context.Context, query *gorm.DB, jobID string, after uint, id func(T) uint, prepare func([]T) error, visit func(T) bool) error {
	query = query.Session(&gorm.Session{Context: ctx})
	for {
		var rows []T
		if err := query.Where("job_id = ? AND id > ?", jobID, after).Order("id").Limit(scanBatch).Find(&rows).Error; err != nil {
			return err
		}
		if prepare != nil {
			if err := prepare(rows); err != nil {
				return err
			}
		}
		for _, row := range rows {
			if !visit(row) {
				return nil
			}
			after = id(row)
		}
		if len(rows) < scanBatch {
			return nil
		}
	}
}
