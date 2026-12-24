package output

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/parser"
	"wiremind/internal/store"
)

// WriteJSON writes every field of a ParseResult to its own JSON file under dir.
// The directory is created if it does not exist.
//
// Output files:
//
//	meta.json         — source metadata + run timestamp
//	raw_stats.json    — packet counters, protocol breakdown, capture duration
//	flows.json        — reconstructed TCP/UDP flows
//	flow_health.json  — per-flow anomaly indicators
//	dns.json          — DNS query/response events
//	tls.json          — TLS ClientHello events (SNI, cipher suites)
//	http.json         — reassembled HTTP request/response pairs
//	icmp.json         — ICMP/ICMPv6 events
func WriteJSON(result parser.ParseResult, dir string) error {
	return WriteJSONContext(context.Background(), result, dir)
}

func WriteJSONContext(ctx context.Context, result parser.ParseResult, dir string) error {
	_, span := observability.StartSpan(ctx, "output_write",
		attribute.String("output.kind", "raw"),
		attribute.Int("file.count", 8),
	)
	defer span.End()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		observability.RecordSpanError(span, err)
		return fmt.Errorf("output: create dir %s: %w", dir, err)
	}

	data := []struct {
		name string
		val  any
	}{
		{"meta.json", newMetaEnvelope(result)},
		{"raw_stats.json", result.Stats},
		{"flows.json", result.Flows},
		{"flow_health.json", result.FlowHealth},
		{"dns.json", result.DNS},
		{"tls.json", result.TLS},
		{"http.json", result.HTTP},
		{"icmp.json", result.ICMP},
	}

	for _, d := range data {
		if err := writeFile(filepath.Join(dir, d.name), d.val); err != nil {
			observability.RecordSpanError(span, err)
			return err
		}
	}

	slog.Info("output written", "dir", dir, "files", len(data))
	return nil
}

// WriteEnrichedJSON writes the enrichment pipeline results to dir.
func WriteEnrichedJSON(res models.EnrichedResult, dir string) error {
	return WriteEnrichedJSONContext(context.Background(), res, dir)
}

func WriteEnrichedJSONContext(ctx context.Context, res models.EnrichedResult, dir string) error {
	_, span := observability.StartSpan(ctx, "output_write",
		attribute.String("output.kind", "enriched"),
		attribute.Int("file.count", 5),
	)
	defer span.End()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		observability.RecordSpanError(span, err)
		return fmt.Errorf("output: create dir %s: %w", dir, err)
	}

	data := []struct {
		name string
		val  any
	}{
		{"flows.json", res.Flows},
		{"dns.json", res.DNS},
		{"tls.json", res.TLS},
		{"http.json", res.HTTP},
		{"icmp.json", res.ICMP},
	}

	for _, d := range data {
		if err := writeFile(filepath.Join(dir, d.name), d.val); err != nil {
			observability.RecordSpanError(span, err)
			return err
		}
	}

	slog.Info("enriched output written", "dir", dir, "files", len(data))
	return nil
}

// WriteToPostgres persists the enriched results to the database.
func WriteToPostgres(jobID string, res models.EnrichedResult, s *store.PostgresStore) error {
	return WriteToPostgresContext(context.Background(), jobID, res, s)
}

func WriteToPostgresContext(ctx context.Context, jobID string, res models.EnrichedResult, s *store.PostgresStore) error {
	_, span := observability.StartSpan(ctx, "postgres_persist",
		attribute.Int("flow.count", len(res.Flows)),
		attribute.Int("dns.count", len(res.DNS)),
		attribute.Int("tls.count", len(res.TLS)),
		attribute.Int("http.count", len(res.HTTP)),
		attribute.Int("icmp.count", len(res.ICMP)),
	)
	defer span.End()

	if s == nil {
		return nil
	}
	if err := s.SaveEnrichedResult(jobID, res); err != nil {
		observability.RecordSpanError(span, err)
		return fmt.Errorf("output: postgres: %w", err)
	}
	slog.Info("results persisted to postgres")
	return nil
}

// writeFile marshals v to indented JSON and writes it to path.
func writeFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("output: marshal %s: %w", filepath.Base(path), err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("output: write %s: %w", path, err)
	}
	slog.Debug("wrote output file", "path", path, "bytes", len(b))
	return nil
}

// runMeta wraps SourceMeta with a run timestamp for audit purposes.
type runMeta struct {
	Source    any       `json:"source"`
	WrittenAt time.Time `json:"written_at"`
}

func newMetaEnvelope(result parser.ParseResult) runMeta {
	return runMeta{
		Source:    result.Meta,
		WrittenAt: time.Now().UTC(),
	}
}
