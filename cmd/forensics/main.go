package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/attribute"

	"wiremind/config"
	"wiremind/internal/api"
	"wiremind/internal/enrichment"
	"wiremind/internal/input"
	"wiremind/internal/models"
	"wiremind/internal/observability"
	"wiremind/internal/output"
	"wiremind/internal/parser"
	"wiremind/internal/queue"
	"wiremind/internal/store"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func initSentry(cfg config.SentryConfig) {
	if !cfg.Enabled {
		return
	}
	err := sentry.Init(sentry.ClientOptions{
		Dsn:         cfg.DSN,
		Environment: cfg.Environment,
		Release:     cfg.Release,
	})
	if err != nil {
		slog.Error("sentry.Init failed", "err", err)
	} else {
		slog.Info("sentry initialized")
	}
}

func initTracing(ctx context.Context, cfg config.TracingConfig) func(context.Context) error {
	shutdown, err := observability.InitTracing(ctx, cfg)
	if err != nil {
		slog.Error("tracing initialization failed", "err", err)
		return func(context.Context) error { return nil }
	}
	if cfg.Enabled {
		slog.Info("tracing initialized", "service_name", cfg.ServiceName, "otlp_endpoint", cfg.OTLPEndpoint)
	}
	return shutdown
}

var rootCmd = &cobra.Command{
	Use:   "forensics",
	Short: "Network forensics pipeline — parse PCAPs, detect threats, map to MITRE ATT&CK",
}

var parseCmd = &cobra.Command{
	Use:   "parse",
	Short: "Parse a packet source and emit structured JSON",
	RunE:  runParse,
}

var workerCmd = &cobra.Command{
	Use:   "worker",
	Short: "Start a background worker to process PCAPs from Redis",
	RunE:  runWorker,
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the HTTP API server without parsing (connects to existing DB)",
	RunE:  runServe,
}

var (
	flagInput     string
	flagFile      string
	flagInterface string
	flagOutput    string
	flagConfig    string
	flagServe     bool
	flagAsync     bool
)

type workerHeartbeatState struct {
	mu           sync.Mutex
	status       queue.WorkerStatus
	currentJobID string
}

func (s *workerHeartbeatState) set(status queue.WorkerStatus, jobID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
	s.currentJobID = jobID
}

func (s *workerHeartbeatState) snapshot() (queue.WorkerStatus, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.currentJobID
}

func recordWorkerFailure(db *store.PostgresStore, workerID string, job *queue.Job, stage string, err error, packetCount int, flowCount int) {
	if job == nil {
		return
	}
	errorClass := observability.ErrorClass(err)
	observability.CaptureWorkerFailure(observability.WorkerFailureContext{
		JobID:       job.ID,
		RequestID:   job.RequestID,
		TraceID:     job.TraceID,
		WorkerID:    workerID,
		Stage:       stage,
		InputPath:   job.InputPath,
		PacketCount: packetCount,
		FlowCount:   flowCount,
	}, err)
	observability.DefaultMetrics().RecordJobLifecycle(observability.JobFailed)
	slog.Error("worker job failed",
		"job_id", job.ID,
		"request_id", job.RequestID,
		"trace_id", job.TraceID,
		"worker_id", workerID,
		"stage", stage,
		"packet_count", packetCount,
		"flow_count", flowCount,
		"error_class", errorClass,
		"err", err,
	)
	if db == nil {
		return
	}
	j, getErr := db.GetJob(job.ID)
	if getErr != nil {
		slog.Warn("failed to load job for failure update",
			"job_id", job.ID,
			"request_id", job.RequestID,
			"trace_id", job.TraceID,
			"worker_id", workerID,
			"stage", stage,
			"error_class", observability.ErrorClass(getErr),
			"err", getErr,
		)
		return
	}
	j.Status = models.JobFailed
	j.Error = observability.RedactString(err.Error())
	j.PacketCount = packetCount
	j.FlowCount = flowCount
	if saveErr := db.SaveJob(j); saveErr != nil {
		slog.Warn("failed to persist job failure status",
			"job_id", job.ID,
			"request_id", job.RequestID,
			"trace_id", job.TraceID,
			"worker_id", workerID,
			"stage", stage,
			"error_class", observability.ErrorClass(saveErr),
			"err", saveErr,
		)
	}
}

func init() {
	parseCmd.Flags().StringVar(&flagInput, "input", "file", "Input source type: file|pcapng|live|pipe")
	parseCmd.Flags().StringVar(&flagFile, "file", "", "Path to .pcap or .pcapng file (for --input file|pcapng)")
	parseCmd.Flags().StringVar(&flagInterface, "interface", "", "Network interface name (for --input live)")
	parseCmd.Flags().StringVar(&flagOutput, "output", "./output", "Directory to write JSON output files")
	parseCmd.Flags().StringVar(&flagConfig, "config", "config/config.yaml", "Path to config file")
	parseCmd.Flags().BoolVar(&flagServe, "serve", false, "Start the HTTP API server after parsing")
	parseCmd.Flags().BoolVar(&flagAsync, "async", false, "Push job to Redis instead of processing immediately")

	workerCmd.Flags().StringVar(&flagConfig, "config", "config/config.yaml", "Path to config file")
	serveCmd.Flags().StringVar(&flagConfig, "config", "config/config.yaml", "Path to config file")

	rootCmd.AddCommand(parseCmd)
	rootCmd.AddCommand(workerCmd)
	rootCmd.AddCommand(serveCmd)
}

func runParse(cmd *cobra.Command, args []string) error {
	// --- logger ------------------------------------------------------------
	observability.ConfigureDefaultLogger(os.Stdout, "json", "info")

	// --- config ------------------------------------------------------------
	cfg, err := config.Load(flagConfig)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	observability.ConfigureDefaultLogger(os.Stdout, "json", cfg.LogLevel)

	shutdownTracing := initTracing(context.Background(), cfg.Tracing)
	defer shutdownTracing(context.Background())

	initSentry(cfg.Sentry)
	defer sentry.Flush(2 * time.Second)

	jobFolders := queue.JobFolders(cfg) // before --output changes the config

	// honour --output flag over config value
	if flagOutput != "" {
		cfg.OutputDir = flagOutput
	}

	slog.Info("parse started",
		"input", flagInput,
		"output", cfg.OutputDir,
	)

	// --- redis ------------------------------------------------------------
	if flagAsync {
		if !cfg.Redis.Enabled {
			return fmt.Errorf("redis must be enabled in config for --async mode")
		}
		// The worker would refuse the job later. Without --async, any path is fine.
		if _, _, err := jobFolders.Resolve(flagFile, cfg.OutputDir); err != nil {
			return fmt.Errorf("queue %s: %w", flagFile, err)
		}

		q, err := queue.NewRedisQueue(cfg.Redis)
		if err != nil {
			return fmt.Errorf("connect to redis: %w", err)
		}
		defer q.Close()

		job := queue.Job{
			ID:         uuid.New().String(),
			InputPath:  flagFile,
			OutputPath: cfg.OutputDir,
			RequestID:  observability.NewCorrelationID(),
			TraceID:    observability.NewCorrelationID(),
			CreatedAt:  time.Now(),
		}
		jobCtx, publishSpan := observability.StartSpan(context.Background(), "redis_publish",
			attribute.String("job.id", job.ID),
			attribute.String("messaging.system", "redis"),
			attribute.String("messaging.destination.name", queue.QueueName),
		)
		job.InjectTraceContext(jobCtx)

		if err := q.PublishJob(jobCtx, job); err != nil {
			observability.RecordSpanError(publishSpan, err)
			publishSpan.End()
			return fmt.Errorf("publish job: %w", err)
		}
		publishSpan.End()

		slog.Info("job published to redis", "job_id", job.ID, "file", flagFile)
		return nil
	}

	// --- source ------------------------------------------------------------
	src, err := input.NewPacketSource(input.SourceType(flagInput), input.SourceConfig{
		FilePath:  flagFile,
		Interface: flagInterface,
	})
	if err != nil {
		return fmt.Errorf("create source: %w", err)
	}

	if err := src.Open(); err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer src.Close()

	// --- parse -------------------------------------------------------------
	result := parser.ParseContext(context.Background(), src, cfg)

	// --- enrichment --------------------------------------------------------
	ep, err := enrichment.NewPipeline(cfg)
	if err != nil {
		return fmt.Errorf("init enrichment pipeline: %w", err)
	}
	defer ep.Close()

	enriched := ep.EnrichContext(context.Background(), result)

	// --- persistence -------------------------------------------------------
	var db *store.PostgresStore
	if cfg.Postgres.Enabled {
		db, err = store.NewPostgresStore(cfg.Postgres)
		if err != nil {
			slog.Warn("failed to connect to postgres, skipping DB persistence", "err", err)
		} else {
			defer db.Close()
		}
	}

	// --- write -------------------------------------------------------------
	if err := output.WriteJSONContext(context.Background(), result, cfg.OutputDir); err != nil {
		return fmt.Errorf("write raw output: %w", err)
	}

	// Write enriched results to filesystem
	if err := output.WriteEnrichedJSONContext(context.Background(), enriched, filepath.Join(cfg.OutputDir, "enriched")); err != nil {
		slog.Warn("failed to write enriched results", "err", err)
	}

	// Persist to Postgres if enabled
	if db != nil {
		inputPath := flagFile
		if inputPath == "" {
			inputPath = flagInterface
		}
		job := models.Job{
			ID:          uuid.New().String(),
			InputPath:   inputPath,
			OutputPath:  cfg.OutputDir,
			PacketCount: result.Stats.TotalPackets,
			FlowCount:   len(result.Flows),
		}
		if err := persistParseRun(context.Background(), db, job, enriched); err != nil {
			slog.Warn("failed to persist to postgres", "job_id", job.ID, "err", err)
		} else {
			slog.Info("parse run stored as job", "job_id", job.ID)
		}
	}

	slog.Info("done",
		"packets", result.Stats.TotalPackets,
		"flows", len(result.Flows),
		"output", cfg.OutputDir,
	)

	if flagServe {
		var q *queue.RedisQueue
		if cfg.Redis.Enabled {
			q, err = queue.NewRedisQueue(cfg.Redis)
			if err != nil {
				slog.Warn("failed to connect to redis, async submission disabled", "err", err)
			} else {
				defer q.Close()
			}
		}

		srv := api.NewServer(cfg, ep, db, q)
		srv.UpdateResults(enriched)
		return srv.Start()
	}

	return nil
}

func runWorker(cmd *cobra.Command, args []string) error {
	observability.ConfigureDefaultLogger(os.Stdout, "json", "info")

	cfg, err := config.Load(flagConfig)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	observability.ConfigureDefaultLogger(os.Stdout, "json", cfg.LogLevel)

	shutdownTracing := initTracing(context.Background(), cfg.Tracing)
	defer shutdownTracing(context.Background())

	initSentry(cfg.Sentry)
	defer sentry.Flush(2 * time.Second)
	stopProfiling := startProfilingServer(cfg.Profiling)
	defer stopProfiling()
	stopMetrics := startWorkerMetrics(cfg.WorkerMetricsAddr)
	defer stopMetrics()

	if !cfg.Redis.Enabled {
		return fmt.Errorf("redis must be enabled for worker mode")
	}

	q, err := queue.NewRedisQueue(cfg.Redis)
	if err != nil {
		return fmt.Errorf("connect to redis: %w", err)
	}
	defer q.Close()

	ep, err := enrichment.NewPipeline(cfg)
	if err != nil {
		return fmt.Errorf("init enrichment pipeline: %w", err)
	}
	defer ep.Close()

	var db *store.PostgresStore
	if cfg.Postgres.Enabled {
		db, err = store.NewPostgresStore(cfg.Postgres)
		if err != nil {
			slog.Warn("failed to connect to postgres, skipping DB persistence", "err", err)
		} else {
			defer db.Close()
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hostname, _ := os.Hostname()
	workerID := fmt.Sprintf("%s-%d-%s", hostname, os.Getpid(), uuid.NewString())
	heartbeatState := &workerHeartbeatState{status: queue.WorkerStatusIdle}
	startedAt := time.Now()
	registerHeartbeat := func() {
		status, currentJobID := heartbeatState.snapshot()
		err := q.RegisterWorkerHeartbeat(ctx, queue.WorkerHeartbeat{
			ID:           workerID,
			Hostname:     hostname,
			PID:          os.Getpid(),
			Status:       status,
			CurrentJobID: currentJobID,
			StartedAt:    startedAt,
			UpdatedAt:    time.Now(),
		}, 5*time.Minute)
		if err != nil {
			slog.Warn("failed to register worker heartbeat", "err", err, "worker_id", workerID)
		}
	}
	registerHeartbeat()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				registerHeartbeat()
			}
		}
	}()

	jobFolders := queue.JobFolders(cfg)
	slog.Info("worker started, waiting for jobs...", "worker_id", workerID)

	for {
		select {
		case <-ctx.Done():
			slog.Info("worker shutting down")
			return nil
		default:
			job, err := q.ConsumeJob(ctx)
			if err != nil {
				if err == context.Canceled {
					return nil
				}
				slog.Error("failed to consume job", "err", err)
				time.Sleep(2 * time.Second)
				continue
			}

			heartbeatState.set(queue.WorkerStatusBusy, job.ID)
			registerHeartbeat()
			observability.DefaultMetrics().RecordJobLifecycle(observability.JobStarted)
			jobCtx := observability.ExtractTraceContext(ctx, job.TraceCarrier())
			jobCtx = observability.WithCorrelationIDs(jobCtx, job.RequestID, job.TraceID)
			jobCtx, jobSpan := observability.StartSpan(jobCtx, "job_process",
				attribute.String("job.id", job.ID),
				attribute.String("worker.id", workerID),
			)

			processStarted := time.Now()
			slog.Info("processing job",
				"job_id", job.ID,
				"request_id", job.RequestID,
				"trace_id", job.TraceID,
				"worker_id", workerID,
				"stage", "claimed",
				"file", job.InputPath,
			)

			// Update job status to processing
			if db != nil {
				if err := markJobProcessing(db, job); err != nil {
					slog.Warn("failed to mark job processing", "job_id", job.ID, "err", err)
				}
			}

			// The API checked this too, but a job can also be put in Redis directly.
			inputPath, outDir, err := jobFolders.Resolve(job.InputPath, job.OutputPath)
			if err != nil {
				observability.RecordSpanError(jobSpan, err)
				jobSpan.End()
				recordWorkerFailure(db, workerID, job, "check_folders", err, 0, 0)
				heartbeatState.set(queue.WorkerStatusIdle, "")
				registerHeartbeat()
				continue
			}

			// Process job (simplified version of runParse logic)
			src, err := input.NewPacketSource(input.SourceFile, input.SourceConfig{
				FilePath: inputPath,
			})
			if err != nil {
				observability.RecordSpanError(jobSpan, err)
				jobSpan.End()
				recordWorkerFailure(db, workerID, job, "create_source", err, 0, 0)
				heartbeatState.set(queue.WorkerStatusIdle, "")
				registerHeartbeat()
				continue
			}

			if err := src.Open(); err != nil {
				observability.RecordSpanError(jobSpan, err)
				jobSpan.End()
				recordWorkerFailure(db, workerID, job, "open_source", err, 0, 0)
				heartbeatState.set(queue.WorkerStatusIdle, "")
				registerHeartbeat()
				continue
			}

			result := parser.ParseContext(jobCtx, src, cfg)
			src.Close()

			enriched := ep.EnrichContext(jobCtx, result)

			// Write output
			jobFailed := false
			var firstJobErr error
			if err := output.WriteJSONContext(jobCtx, result, outDir); err != nil {
				recordWorkerFailure(db, workerID, job, "write_raw_output", err, result.Stats.TotalPackets, len(result.Flows))
				jobFailed = true
				firstJobErr = err
			}
			if err := output.WriteEnrichedJSONContext(jobCtx, enriched, filepath.Join(outDir, "enriched")); err != nil {
				recordWorkerFailure(db, workerID, job, "write_enriched_output", err, result.Stats.TotalPackets, len(result.Flows))
				jobFailed = true
				if firstJobErr == nil {
					firstJobErr = err
				}
			}
			if db != nil {
				if err := output.WriteToPostgresContext(jobCtx, job.ID, enriched, db); err != nil {
					recordWorkerFailure(db, workerID, job, "postgres_persist", err, result.Stats.TotalPackets, len(result.Flows))
					jobFailed = true
					if firstJobErr == nil {
						firstJobErr = err
					}
				}

				// Update job status to completed
				if !jobFailed {
					if j, err := db.GetJob(job.ID); err == nil {
						j.Status = models.JobCompleted
						j.PacketCount = result.Stats.TotalPackets
						j.FlowCount = len(result.Flows)
						_ = db.SaveJob(j)
					}
				}
			}

			heartbeatState.set(queue.WorkerStatusIdle, "")
			registerHeartbeat()
			if jobFailed {
				observability.RecordSpanError(jobSpan, firstJobErr)
				jobSpan.End()
				continue
			}
			_, completeSpan := observability.StartSpan(jobCtx, "job_complete",
				attribute.String("job.id", job.ID),
				attribute.Int("packet.count", result.Stats.TotalPackets),
				attribute.Int("flow.count", len(result.Flows)),
			)
			completeSpan.End()
			jobSpan.End()
			observability.DefaultMetrics().RecordJobLifecycle(observability.JobCompleted)

			slog.Info("job completed",
				"job_id", job.ID,
				"request_id", job.RequestID,
				"trace_id", job.TraceID,
				"worker_id", workerID,
				"stage", "completed",
				"packet_count", result.Stats.TotalPackets,
				"flow_count", len(result.Flows),
				"latency_ms", float64(time.Since(processStarted).Microseconds())/1000,
			)
		}
	}
}

func runServe(cmd *cobra.Command, args []string) error {
	observability.ConfigureDefaultLogger(os.Stdout, "json", "info")

	cfg, err := config.Load(flagConfig)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	observability.ConfigureDefaultLogger(os.Stdout, "json", cfg.LogLevel)

	shutdownTracing := initTracing(context.Background(), cfg.Tracing)
	defer shutdownTracing(context.Background())

	initSentry(cfg.Sentry)
	defer sentry.Flush(2 * time.Second)

	ep, err := enrichment.NewPipeline(cfg)
	if err != nil {
		return fmt.Errorf("init enrichment pipeline: %w", err)
	}
	defer ep.Close()

	var db *store.PostgresStore
	if cfg.Postgres.Enabled {
		db, err = store.NewPostgresStore(cfg.Postgres)
		if err != nil {
			slog.Warn("failed to connect to postgres", "err", err)
		} else {
			defer db.Close()
		}
	}

	var q *queue.RedisQueue
	if cfg.Redis.Enabled {
		q, err = queue.NewRedisQueue(cfg.Redis)
		if err != nil {
			slog.Warn("failed to connect to redis, async submission disabled", "err", err)
		} else {
			defer q.Close()
		}
	}

	srv := api.NewServer(cfg, ep, db, q)
	return srv.Start()
}
