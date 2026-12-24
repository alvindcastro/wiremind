package api

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"wiremind/internal/queue"
)

type ComponentStatus string

const (
	ComponentUp             ComponentStatus = "up"
	ComponentDegraded       ComponentStatus = "degraded"
	ComponentDown           ComponentStatus = "down"
	ComponentNotInitialized ComponentStatus = "not_initialized"
)

const (
	workerStaleAfter             = 30 * time.Second
	metricsRefreshInterval       = 15 * time.Second // as often as Prometheus reads them
	lowDiskFreeRatio             = 0.01
	lowDiskFreeBytes       int64 = 64 * 1024 * 1024
)

type healthResponse struct {
	Status                    ComponentStatus        `json:"status"`
	CheckedAt                 time.Time              `json:"checked_at"`
	Postgres                  ComponentStatus        `json:"postgres"`
	PostgresLatencyMS         float64                `json:"postgres_latency_ms,omitempty"`
	PostgresError             string                 `json:"postgres_error,omitempty"`
	Redis                     ComponentStatus        `json:"redis"`
	RedisLatencyMS            float64                `json:"redis_latency_ms,omitempty"`
	RedisError                string                 `json:"redis_error,omitempty"`
	QueueDepth                int                    `json:"queue_depth"`
	InFlightJobs              int                    `json:"in_flight_jobs"`
	RetryCount                int                    `json:"retry_count"`
	DeadLetterCount           int                    `json:"dead_letter_count"`
	OldestQueuedJobAgeSeconds int64                  `json:"oldest_queued_job_age_seconds"`
	ActiveWorkerCount         int                    `json:"active_worker_count"`
	StaleWorkerCount          int                    `json:"stale_worker_count"`
	Workers                   []queue.WorkerSnapshot `json:"workers,omitempty"`
	DiskFreeBytes             int64                  `json:"disk_free_bytes"`
	Disk                      []diskHealth           `json:"disk"`
	Errors                    []componentError       `json:"errors,omitempty"`
}

type componentError struct {
	Component string `json:"component"`
	Message   string `json:"message"`
}

type diskHealth struct {
	Name       string          `json:"name"`
	Path       string          `json:"path"`
	Status     ComponentStatus `json:"status"`
	FreeBytes  int64           `json:"free_bytes"`
	TotalBytes int64           `json:"total_bytes,omitempty"`
	Error      string          `json:"error,omitempty"`
}

type diskCheckFunc func(paths []string) []diskHealth

func (s *Server) buildHealth(ctx context.Context) healthResponse {
	health := healthResponse{
		Status:    ComponentUp,
		CheckedAt: time.Now().UTC(),
		Postgres:  ComponentNotInitialized,
		Redis:     ComponentNotInitialized,
		Disk:      []diskHealth{},
	}

	if s.cfg.Postgres.Enabled {
		if s.store == nil {
			health.Postgres = ComponentNotInitialized
			health.Errors = append(health.Errors, componentError{Component: "postgres", Message: "enabled but store is not initialized"})
		} else {
			start := time.Now()
			pingCtx, cancel := context.WithTimeout(ctx, s.checkTimeout)
			err := s.store.Ping(pingCtx)
			cancel()
			if err != nil {
				health.Postgres = ComponentDown
				health.PostgresError = err.Error()
				health.Errors = append(health.Errors, componentError{Component: "postgres", Message: err.Error()})
			} else {
				health.Postgres = ComponentUp
				health.PostgresLatencyMS = float64(time.Since(start).Microseconds()) / 1000
			}
		}
	}

	if s.cfg.Redis.Enabled {
		if s.queue == nil {
			health.Redis = ComponentNotInitialized
			health.Errors = append(health.Errors, componentError{Component: "redis", Message: "enabled but queue is not initialized"})
		} else {
			queueCtx, cancel := context.WithTimeout(ctx, s.checkTimeout)
			queueHealth, err := s.queue.QueueHealth(queueCtx, workerStaleAfter)
			cancel()
			health.Redis = apiComponentStatus(queueHealth.Redis)
			health.RedisLatencyMS = queueHealth.RedisLatencyMS
			health.RedisError = queueHealth.RedisError
			health.QueueDepth = queueHealth.QueueDepth
			health.InFlightJobs = queueHealth.InFlightJobs
			health.RetryCount = queueHealth.RetryCount
			health.DeadLetterCount = queueHealth.DeadLetterCount
			health.OldestQueuedJobAgeSeconds = queueHealth.OldestQueuedJobAgeSecond
			health.ActiveWorkerCount = queueHealth.ActiveWorkerCount
			health.StaleWorkerCount = queueHealth.StaleWorkerCount
			health.Workers = queueHealth.Workers
			if err != nil && health.RedisError == "" {
				health.RedisError = err.Error()
			}
			if health.RedisError != "" {
				health.Errors = append(health.Errors, componentError{Component: "redis", Message: health.RedisError})
			}
			if health.ActiveWorkerCount == 0 {
				health.Errors = append(health.Errors, componentError{Component: "workers", Message: "no active worker heartbeats"})
			}
			if health.StaleWorkerCount > 0 {
				health.Errors = append(health.Errors, componentError{Component: "workers", Message: "stale worker heartbeats detected"})
			}
		}
	}

	health.Disk = s.diskChecker(healthDiskPaths(s.cfg.OutputDir))
	health.DiskFreeBytes = minDiskFreeBytes(health.Disk)
	for _, disk := range health.Disk {
		if disk.Status != ComponentUp {
			msg := disk.Error
			if msg == "" {
				msg = "disk check degraded"
			}
			health.Errors = append(health.Errors, componentError{Component: "disk:" + disk.Name, Message: msg})
		}
	}

	health.Status = aggregateHealthStatus(health)
	return health
}

func aggregateHealthStatus(health healthResponse) ComponentStatus {
	for _, status := range []ComponentStatus{health.Postgres, health.Redis} {
		if status == ComponentDown {
			return ComponentDown
		}
		if status == ComponentDegraded {
			return ComponentDegraded
		}
	}
	for _, disk := range health.Disk {
		if disk.Status == ComponentDown {
			return ComponentDown
		}
		if disk.Status == ComponentDegraded {
			return ComponentDegraded
		}
	}
	if health.ActiveWorkerCount == 0 && health.Redis == ComponentUp {
		return ComponentDegraded
	}
	if health.StaleWorkerCount > 0 {
		return ComponentDegraded
	}
	if len(health.Errors) > 0 {
		return ComponentDegraded
	}
	return ComponentUp
}

func apiComponentStatus(status queue.ComponentStatus) ComponentStatus {
	switch status {
	case queue.ComponentUp:
		return ComponentUp
	case queue.ComponentDegraded:
		return ComponentDegraded
	case queue.ComponentDown:
		return ComponentDown
	case queue.ComponentNotInitialized:
		return ComponentNotInitialized
	default:
		return ComponentDegraded
	}
}

func healthDiskPaths(outputDir string) []string {
	if outputDir == "" {
		outputDir = "./output"
	}
	return []string{".", outputDir, os.TempDir()}
}

func checkDiskHealth(paths []string) []diskHealth {
	names := []string{"input", "output", "temp"}
	checks := make([]diskHealth, 0, len(paths))
	for i, path := range paths {
		name := "path"
		if i < len(names) {
			name = names[i]
		}
		checks = append(checks, statDisk(name, path))
	}
	return checks
}

func statDisk(name string, path string) diskHealth {
	resolved := nearestExistingPath(path)
	var stat syscall.Statfs_t
	if err := syscall.Statfs(resolved, &stat); err != nil {
		return diskHealth{
			Name:   name,
			Path:   path,
			Status: ComponentDown,
			Error:  err.Error(),
		}
	}

	freeBytes := int64(stat.Bavail) * int64(stat.Bsize)
	totalBytes := int64(stat.Blocks) * int64(stat.Bsize)
	status := ComponentUp
	var errMsg string
	if totalBytes > 0 {
		freeRatio := float64(freeBytes) / float64(totalBytes)
		if freeBytes < lowDiskFreeBytes || freeRatio < lowDiskFreeRatio {
			status = ComponentDegraded
			errMsg = "free space below threshold"
		}
	}

	return diskHealth{
		Name:       name,
		Path:       path,
		Status:     status,
		FreeBytes:  freeBytes,
		TotalBytes: totalBytes,
		Error:      errMsg,
	}
}

func nearestExistingPath(path string) string {
	if path == "" {
		return "."
	}
	cleaned := filepath.Clean(path)
	for {
		if _, err := os.Stat(cleaned); err == nil {
			return cleaned
		}
		parent := filepath.Dir(cleaned)
		if parent == cleaned {
			return "."
		}
		cleaned = parent
	}
}

func minDiskFreeBytes(disks []diskHealth) int64 {
	var min int64
	for _, disk := range disks {
		if disk.FreeBytes <= 0 {
			continue
		}
		if min == 0 || disk.FreeBytes < min {
			min = disk.FreeBytes
		}
	}
	return min
}
