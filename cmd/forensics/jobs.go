package main

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/output"
	"wiremind/internal/queue"
	"wiremind/internal/store"
)

// markJobProcessing moves a job to processing. Jobs queued by `parse --async`
// have no row yet, so it creates one from the queue payload.
func markJobProcessing(db *store.PostgresStore, job *queue.Job) error {
	record, err := db.GetJob(job.ID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		record = &models.Job{
			ID:         job.ID,
			InputPath:  job.InputPath,
			OutputPath: job.OutputPath,
			CreatedAt:  job.CreatedAt,
		}
	} else if err != nil {
		return fmt.Errorf("load job: %w", err)
	}
	record.Status = models.JobProcessing
	return db.SaveJob(record)
}

// persistParseRun stores a synchronous parse as a job, so its evidence can be
// queried by job ID like a queued run.
func persistParseRun(ctx context.Context, db *store.PostgresStore, job models.Job, enriched models.EnrichedResult) error {
	saveErr := output.WriteToPostgresContext(ctx, job.ID, enriched, db)
	job.Status = models.JobCompleted
	if saveErr != nil {
		job.Status = models.JobFailed
		job.Error = observability.RedactString(saveErr.Error())
	}
	return errors.Join(saveErr, db.SaveJob(&job))
}
