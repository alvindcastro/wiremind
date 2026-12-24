package queue

import (
	"testing"
	"time"
)

func TestSummarizeWorkersDetectsActiveBusyAndStaleWorkers(t *testing.T) {
	now := time.Date(2026, 5, 8, 10, 0, 0, 0, time.UTC)
	workers := []WorkerHeartbeat{
		{
			ID:           "worker-active",
			Hostname:     "host-a",
			PID:          1001,
			Status:       WorkerStatusBusy,
			CurrentJobID: "job-1",
			StartedAt:    now.Add(-10 * time.Minute),
			UpdatedAt:    now.Add(-10 * time.Second),
		},
		{
			ID:        "worker-stale",
			Hostname:  "host-b",
			PID:       1002,
			Status:    WorkerStatusIdle,
			StartedAt: now.Add(-20 * time.Minute),
			UpdatedAt: now.Add(-2 * time.Minute),
		},
	}

	summary := SummarizeWorkers(workers, now, 30*time.Second)

	if summary.ActiveCount != 1 {
		t.Fatalf("Expected 1 active worker, got %+v", summary)
	}
	if summary.StaleCount != 1 {
		t.Fatalf("Expected 1 stale worker, got %+v", summary)
	}
	if summary.InFlightJobs != 1 {
		t.Fatalf("Expected 1 in-flight job from busy worker heartbeat, got %+v", summary)
	}
	if len(summary.Workers) != 2 {
		t.Fatalf("Expected 2 worker snapshots, got %+v", summary.Workers)
	}
	if summary.Workers[1].Status != WorkerStatusStale || !summary.Workers[1].Stale {
		t.Fatalf("Expected stale worker status, got %+v", summary.Workers[1])
	}
}

func TestOldestQueuedJobAgeUsesOldestCreatedAt(t *testing.T) {
	now := time.Date(2026, 5, 8, 10, 0, 0, 0, time.UTC)
	jobs := []Job{
		{ID: "newer", CreatedAt: now.Add(-15 * time.Second)},
		{ID: "older", CreatedAt: now.Add(-90 * time.Second)},
	}

	age := OldestQueuedJobAgeSeconds(jobs, now)

	if age != 90 {
		t.Fatalf("Expected oldest queued job age 90 seconds, got %d", age)
	}
}
