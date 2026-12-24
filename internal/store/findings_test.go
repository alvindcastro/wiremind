package store

import (
	"errors"
	"testing"
	"time"

	"gorm.io/gorm"

	"wiremind/internal/models"
)

func TestFindingsAreStoredByJobAndRun(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	assertFindingsAreStoredByJobAndRun(t, store)
}

func assertFindingsAreStoredByJobAndRun(t *testing.T, store *PostgresStore) {
	t.Helper()
	if _, err := store.GetLatestAnalysisRun(jobA); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected no run before analysis, got err=%v", err)
	}

	start := time.Date(2024, 7, 30, 12, 0, 0, 0, time.UTC)
	save := func(job, run string, created time.Time, findingType, text string) {
		t.Helper()
		if err := store.SaveAnalysisRun(&models.AnalysisRun{
			JobID: job, RunID: run, CreatedAt: created, Summary: text,
			AttackChain: map[string]any{"nodes": []any{text}},
			Findings:    []models.Finding{{FindingID: run + ":1", Type: findingType, Description: text, Timestamp: start}},
		}); err != nil {
			t.Fatalf("save %s/%s: %v", job, run, err)
		}
	}
	// Both jobs use the same run ID, and the text holds bytes Postgres rejects.
	save(jobA, "run-1", start, "OLD", "a\x00b\xffc")
	save(jobB, "run-1", start.Add(time.Hour), "OTHER_JOB", "x")
	save(jobA, "run-2", start.Add(time.Minute), "FIRST_TRY", "x")
	save(jobA, "run-2", start.Add(time.Minute), "RETRY", "x")

	run, err := store.GetLatestAnalysisRun(jobA)
	if err != nil {
		t.Fatal(err)
	}
	if run.RunID != "run-2" || len(run.Findings) != 1 || run.Findings[0].Type != "RETRY" || !run.Findings[0].Timestamp.Equal(start) {
		t.Fatalf("expected the retried run to replace the first try, got %+v", run)
	}
	if nodes, ok := run.AttackChain["nodes"].([]any); !ok || len(nodes) != 1 {
		t.Fatalf("expected the attack chain, got %+v", run.AttackChain)
	}
}
