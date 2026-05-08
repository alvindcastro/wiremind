package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"wiremind/internal/observability"
)

const (
	InFlightQueueName        = "wiremind:jobs:inflight"
	RetryQueueName           = "wiremind:jobs:retry"
	DeadLetterQueueName      = "wiremind:jobs:dead"
	WorkerHeartbeatKeyPrefix = "wiremind:workers:"
	DefaultWorkerStaleAfter  = 30 * time.Second
)

type ComponentStatus string

const (
	ComponentUp             ComponentStatus = "up"
	ComponentDegraded       ComponentStatus = "degraded"
	ComponentDown           ComponentStatus = "down"
	ComponentNotInitialized ComponentStatus = "not_initialized"
)

type WorkerStatus string

const (
	WorkerStatusIdle  WorkerStatus = "idle"
	WorkerStatusBusy  WorkerStatus = "busy"
	WorkerStatusStale WorkerStatus = "stale"
)

type WorkerHeartbeat struct {
	ID           string       `json:"id"`
	Hostname     string       `json:"hostname,omitempty"`
	PID          int          `json:"pid,omitempty"`
	Status       WorkerStatus `json:"status"`
	CurrentJobID string       `json:"current_job_id,omitempty"`
	StartedAt    time.Time    `json:"started_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

type WorkerSnapshot struct {
	ID           string       `json:"id"`
	Hostname     string       `json:"hostname,omitempty"`
	PID          int          `json:"pid,omitempty"`
	Status       WorkerStatus `json:"status"`
	CurrentJobID string       `json:"current_job_id,omitempty"`
	StartedAt    time.Time    `json:"started_at,omitempty"`
	UpdatedAt    time.Time    `json:"updated_at,omitempty"`
	Stale        bool         `json:"stale"`
}

type WorkerSummary struct {
	ActiveCount  int              `json:"active_count"`
	StaleCount   int              `json:"stale_count"`
	InFlightJobs int              `json:"in_flight_jobs"`
	Workers      []WorkerSnapshot `json:"workers"`
}

type Health struct {
	Redis                    ComponentStatus  `json:"redis"`
	RedisLatencyMS           float64          `json:"redis_latency_ms,omitempty"`
	RedisError               string           `json:"redis_error,omitempty"`
	QueueDepth               int              `json:"queue_depth"`
	InFlightJobs             int              `json:"in_flight_jobs"`
	RetryCount               int              `json:"retry_count"`
	DeadLetterCount          int              `json:"dead_letter_count"`
	OldestQueuedJobAgeSecond int64            `json:"oldest_queued_job_age_seconds"`
	ActiveWorkerCount        int              `json:"active_worker_count"`
	StaleWorkerCount         int              `json:"stale_worker_count"`
	Workers                  []WorkerSnapshot `json:"workers,omitempty"`
}

func SummarizeWorkers(workers []WorkerHeartbeat, now time.Time, staleAfter time.Duration) WorkerSummary {
	if staleAfter <= 0 {
		staleAfter = DefaultWorkerStaleAfter
	}

	summary := WorkerSummary{
		Workers: make([]WorkerSnapshot, 0, len(workers)),
	}
	for _, worker := range workers {
		stale := worker.UpdatedAt.IsZero() || now.Sub(worker.UpdatedAt) > staleAfter
		status := worker.Status
		if stale {
			status = WorkerStatusStale
			summary.StaleCount++
		} else {
			summary.ActiveCount++
			if worker.CurrentJobID != "" || worker.Status == WorkerStatusBusy {
				summary.InFlightJobs++
			}
		}

		summary.Workers = append(summary.Workers, WorkerSnapshot{
			ID:           worker.ID,
			Hostname:     worker.Hostname,
			PID:          worker.PID,
			Status:       status,
			CurrentJobID: worker.CurrentJobID,
			StartedAt:    worker.StartedAt,
			UpdatedAt:    worker.UpdatedAt,
			Stale:        stale,
		})
	}

	return summary
}

func OldestQueuedJobAgeSeconds(jobs []Job, now time.Time) int64 {
	var oldest time.Time
	for _, job := range jobs {
		if job.CreatedAt.IsZero() {
			continue
		}
		if oldest.IsZero() || job.CreatedAt.Before(oldest) {
			oldest = job.CreatedAt
		}
	}
	if oldest.IsZero() || oldest.After(now) {
		return 0
	}
	return int64(now.Sub(oldest).Seconds())
}

func (q *RedisQueue) QueueHealth(ctx context.Context, staleAfter time.Duration) (Health, error) {
	health := Health{Redis: ComponentUp}

	start := time.Now()
	if err := q.client.Ping(ctx).Err(); err != nil {
		q.metrics.ObserveDependencyLatency("redis", "ping", string(ComponentDown), time.Since(start))
		q.metrics.RecordDependencyError("redis", "ping", "down")
		health.Redis = ComponentDown
		health.RedisError = err.Error()
		return health, fmt.Errorf("redis ping: %w", err)
	}
	health.RedisLatencyMS = float64(time.Since(start).Microseconds()) / 1000
	q.metrics.ObserveDependencyLatency("redis", "ping", string(ComponentUp), time.Since(start))

	queueDepth, err := q.client.LLen(ctx, QueueName).Result()
	if err != nil {
		q.metrics.RecordDependencyError("redis", "queue_depth", "query_failed")
		health.Redis = ComponentDegraded
		health.RedisError = fmt.Sprintf("queue depth: %v", err)
		return health, err
	}
	health.QueueDepth = int(queueDepth)

	inFlightCount, err := q.client.LLen(ctx, InFlightQueueName).Result()
	if err == nil {
		health.InFlightJobs = int(inFlightCount)
	}
	retryCount, err := q.client.LLen(ctx, RetryQueueName).Result()
	if err == nil {
		health.RetryCount = int(retryCount)
	}
	deadLetterCount, err := q.client.LLen(ctx, DeadLetterQueueName).Result()
	if err == nil {
		health.DeadLetterCount = int(deadLetterCount)
	}

	rawJobs, err := q.client.LRange(ctx, QueueName, 0, -1).Result()
	if err == nil {
		jobs := make([]Job, 0, len(rawJobs))
		for _, raw := range rawJobs {
			var job Job
			if json.Unmarshal([]byte(raw), &job) == nil {
				jobs = append(jobs, job)
			}
		}
		health.OldestQueuedJobAgeSecond = OldestQueuedJobAgeSeconds(jobs, time.Now())
	}

	workers, err := q.workerHeartbeats(ctx)
	if err != nil {
		health.Redis = ComponentDegraded
		health.RedisError = fmt.Sprintf("worker heartbeat scan: %v", err)
		return health, err
	}
	summary := SummarizeWorkers(workers, time.Now(), staleAfter)
	health.ActiveWorkerCount = summary.ActiveCount
	health.StaleWorkerCount = summary.StaleCount
	health.Workers = summary.Workers
	if summary.InFlightJobs > health.InFlightJobs {
		health.InFlightJobs = summary.InFlightJobs
	}

	q.metrics.ObserveQueue(observability.QueueStats{
		PendingDepth:        health.QueueDepth,
		InFlightJobs:        health.InFlightJobs,
		RetryCount:          health.RetryCount,
		DeadLetterCount:     health.DeadLetterCount,
		OldestJobAgeSeconds: health.OldestQueuedJobAgeSecond,
		ActiveWorkers:       health.ActiveWorkerCount,
		StaleWorkers:        health.StaleWorkerCount,
	})

	return health, nil
}

func (q *RedisQueue) RegisterWorkerHeartbeat(ctx context.Context, heartbeat WorkerHeartbeat, retention time.Duration) error {
	if heartbeat.ID == "" {
		return fmt.Errorf("worker heartbeat id is required")
	}
	if heartbeat.UpdatedAt.IsZero() {
		heartbeat.UpdatedAt = time.Now()
	}
	data, err := json.Marshal(heartbeat)
	if err != nil {
		return fmt.Errorf("marshal worker heartbeat: %w", err)
	}
	return q.client.Set(ctx, WorkerHeartbeatKeyPrefix+heartbeat.ID, data, retention).Err()
}

func (q *RedisQueue) workerHeartbeats(ctx context.Context) ([]WorkerHeartbeat, error) {
	iter := q.client.Scan(ctx, 0, WorkerHeartbeatKeyPrefix+"*", 0).Iterator()
	var workers []WorkerHeartbeat
	for iter.Next(ctx) {
		raw, err := q.client.Get(ctx, iter.Val()).Result()
		if err != nil {
			continue
		}
		var heartbeat WorkerHeartbeat
		if err := json.Unmarshal([]byte(raw), &heartbeat); err == nil {
			workers = append(workers, heartbeat)
		}
	}
	if err := iter.Err(); err != nil {
		return workers, err
	}
	return workers, nil
}
