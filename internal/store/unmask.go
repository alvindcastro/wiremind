package store

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"wiremind/internal/masking"
	"wiremind/internal/models"
)

// LookUpTokens returns the real values behind masked tokens of one job. Tokens that
// do not belong to the job are left out.
//
// This undoes the masking, so it is for people only. Never offer it as an MCP tool.
// Every requested token is recorded before anything is returned, with the name of the
// key that asked, or no name for someone with database access.
func (s *PostgresStore) LookUpTokens(ctx context.Context, jobID string, tokens []string, keyName string) (map[string]string, error) {
	if _, err := s.GetJob(jobID); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("job %s not found", jobID)
		}
		return nil, err
	}
	for _, token := range tokens {
		if err := s.db.WithContext(ctx).Create(&models.TokenLookup{JobID: jobID, Token: token, KeyName: keyName}).Error; err != nil {
			return nil, fmt.Errorf("record lookup: %w", err)
		}
	}
	key, err := s.MaskingKey()
	if err != nil {
		return nil, err
	}
	m, err := masking.New(key, jobID)
	if err != nil {
		return nil, err
	}

	// Masking the evidence again issues the same tokens, next to their values.
	found := map[string]string{}
	collect := func() bool {
		for _, token := range tokens {
			if value, ok := m.Resolve(token); ok {
				found[token] = value
			}
		}
		m.Forget()
		return len(found) < len(tokens)
	}
	for _, scan := range []func() error{
		func() error {
			return s.ScanFlows(ctx, jobID, 0, func(f models.EnrichedFlow) bool { m.Flow(f); return collect() })
		},
		func() error {
			return s.ScanDNS(ctx, jobID, 0, func(e models.EnrichedDNSEvent) bool { m.DNS(e); return collect() })
		},
		func() error {
			return s.ScanTLS(ctx, jobID, 0, func(e models.EnrichedTLSEvent) bool { m.TLS(e); return collect() })
		},
		func() error {
			return s.ScanHTTP(ctx, jobID, 0, func(e models.EnrichedHTTPEvent) bool { m.HTTP(e); return collect() })
		},
		func() error {
			return s.ScanICMP(ctx, jobID, 0, func(e models.EnrichedICMPEvent) bool { m.ICMP(e); return collect() })
		},
	} {
		if len(found) == len(tokens) {
			return found, nil
		}
		if err := scan(); err != nil {
			return nil, err
		}
	}

	run, err := s.GetLatestAnalysisRun(jobID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return found, nil
	}
	if err != nil {
		return nil, err
	}
	for _, f := range run.Findings {
		m.Finding(f)
	}
	collect()
	return found, nil
}
