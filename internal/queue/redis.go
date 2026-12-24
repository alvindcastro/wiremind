package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"wiremind/config"
	"wiremind/internal/observability"
)

const (
	QueueName = "wiremind:jobs"
)

type Job struct {
	ID          string    `json:"id"`
	InputPath   string    `json:"input_path"`
	OutputPath  string    `json:"output_path"`
	RequestID   string    `json:"request_id,omitempty"`
	TraceID     string    `json:"trace_id,omitempty"`
	TraceParent string    `json:"traceparent,omitempty"`
	TraceState  string    `json:"tracestate,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

func (j *Job) InjectTraceContext(ctx context.Context) {
	if j == nil {
		return
	}
	carrier := propagation.MapCarrier{}
	observability.InjectTraceContext(ctx, carrier)
	j.TraceParent = carrier["traceparent"]
	j.TraceState = carrier["tracestate"]
}

func (j Job) TraceCarrier() propagation.MapCarrier {
	carrier := propagation.MapCarrier{}
	if j.TraceParent != "" {
		carrier["traceparent"] = j.TraceParent
	}
	if j.TraceState != "" {
		carrier["tracestate"] = j.TraceState
	}
	return carrier
}

type RedisQueue struct {
	client  *redis.Client
	metrics *observability.Metrics
}

func NewRedisQueue(cfg config.RedisConfig) (*RedisQueue, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("redis is disabled")
	}

	client := redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Password: cfg.Password,
		DB:       cfg.DB,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("redis ping: %w", err)
	}

	return &RedisQueue{client: client, metrics: observability.DefaultMetrics()}, nil
}

func (q *RedisQueue) PublishJob(ctx context.Context, job Job) error {
	job.InjectTraceContext(ctx)
	data, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("marshal job: %w", err)
	}

	if err := q.client.LPush(ctx, QueueName, data).Err(); err != nil {
		return fmt.Errorf("lpush: %w", err)
	}

	q.metrics.RecordJobLifecycle(observability.JobSubmitted)
	return nil
}

func (q *RedisQueue) ConsumeJob(ctx context.Context) (*Job, error) {
	// BRPop blocks until a job is available or context is cancelled
	res, err := q.client.BRPop(ctx, 0, QueueName).Result()
	if err != nil {
		return nil, err
	}

	if len(res) < 2 {
		return nil, fmt.Errorf("unexpected brpop result length")
	}

	var job Job
	if err := json.Unmarshal([]byte(res[1]), &job); err != nil {
		return nil, fmt.Errorf("unmarshal job: %w", err)
	}

	spanCtx := observability.ExtractTraceContext(ctx, job.TraceCarrier())
	_, span := observability.StartSpan(spanCtx, "worker_consume",
		attribute.String("job.id", job.ID),
		attribute.String("messaging.system", "redis"),
		attribute.String("messaging.destination.name", QueueName),
	)
	span.End()

	q.metrics.RecordJobLifecycle(observability.JobClaimed)
	return &job, nil
}

func (q *RedisQueue) Close() error {
	return q.client.Close()
}
