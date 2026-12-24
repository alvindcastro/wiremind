package main

import (
	"context"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"wiremind/internal/models"
	"wiremind/internal/queue"
	"wiremind/internal/store"
)

func newTestStore(t *testing.T) *store.PostgresStore {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	return store.NewTestStore(db)
}

func TestMarkJobProcessingCreatesMissingJobRow(t *testing.T) {
	db := newTestStore(t)
	// `parse --async` publishes to Redis without writing a job row.
	job := &queue.Job{ID: "cli-job", InputPath: "a.pcap", OutputPath: "out", CreatedAt: time.Now()}

	if err := markJobProcessing(db, job); err != nil {
		t.Fatalf("mark processing: %v", err)
	}
	got, err := db.GetJob("cli-job")
	if err != nil {
		t.Fatalf("job row was not created: %v", err)
	}
	if got.Status != models.JobProcessing || got.InputPath != "a.pcap" || got.OutputPath != "out" {
		t.Fatalf("unexpected job row: %+v", got)
	}
}

func TestMarkJobProcessingKeepsExistingJobFields(t *testing.T) {
	db := newTestStore(t)
	if err := db.SaveJob(&models.Job{ID: "api-job", InputPath: "submitted.pcap", Status: models.JobPending}); err != nil {
		t.Fatalf("save job: %v", err)
	}
	if err := markJobProcessing(db, &queue.Job{ID: "api-job", InputPath: "other.pcap"}); err != nil {
		t.Fatalf("mark processing: %v", err)
	}
	got, err := db.GetJob("api-job")
	if err != nil {
		t.Fatalf("get job: %v", err)
	}
	if got.Status != models.JobProcessing || got.InputPath != "submitted.pcap" {
		t.Fatalf("unexpected job row: %+v", got)
	}
}

func TestPersistParseRunMakesEvidenceQueryableByJob(t *testing.T) {
	db := newTestStore(t)
	enriched := models.EnrichedResult{Flows: []models.EnrichedFlow{{FlowID: "f", Flow: models.Flow{FlowID: "f"}}}}

	job := models.Job{ID: "sync-job", InputPath: "a.pcap", PacketCount: 12, FlowCount: 1}
	if err := persistParseRun(context.Background(), db, job, enriched); err != nil {
		t.Fatalf("persist: %v", err)
	}

	got, err := db.GetJob("sync-job")
	if err != nil {
		t.Fatalf("synchronous parse must leave a job row: %v", err)
	}
	if got.Status != models.JobCompleted || got.PacketCount != 12 || got.FlowCount != 1 {
		t.Fatalf("unexpected job row: %+v", got)
	}
	flows, err := db.GetFlows(10, "sync-job", "", "", "")
	if err != nil || len(flows) != 1 {
		t.Fatalf("expected 1 flow for the parse job, got %d err=%v", len(flows), err)
	}
}
