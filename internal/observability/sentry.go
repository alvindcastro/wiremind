package observability

import (
	"context"
	"fmt"
	"net/http"

	"github.com/getsentry/sentry-go"
)

type WorkerFailureContext struct {
	JobID       string
	RequestID   string
	TraceID     string
	WorkerID    string
	Stage       string
	InputPath   string
	PacketCount int
	FlowCount   int
}

func CaptureAPIPanic(ctx context.Context, r *http.Request, route string, recovered any) *sentry.EventID {
	if route == "" && r != nil {
		route = r.Method + " " + r.URL.Path
	}
	event := sentry.NewEvent()
	event.Level = sentry.LevelError
	event.Message = RedactString(fmt.Sprintf("api panic: %v", recovered))
	event.Tags = map[string]string{
		"request_id":  RequestID(ctx),
		"trace_id":    TraceID(ctx),
		"route":       route,
		"error_class": "panic",
	}
	if r != nil {
		event.Tags["method"] = r.Method
	}
	event.Fingerprint = []string{"api_panic", route}
	event.Contexts = map[string]sentry.Context{
		"http": {
			"method": routeMethod(r),
			"route":  route,
			"status": http.StatusInternalServerError,
		},
	}
	return sentry.CaptureEvent(event)
}

func CaptureWorkerFailure(ctx WorkerFailureContext, err error) *sentry.EventID {
	event := sentry.NewEvent()
	event.Level = sentry.LevelError
	event.Message = RedactString(fmt.Sprintf("worker job failed: %v", err))
	event.Tags = map[string]string{
		"job_id":      ctx.JobID,
		"request_id":  ctx.RequestID,
		"trace_id":    ctx.TraceID,
		"worker_id":   ctx.WorkerID,
		"stage":       ctx.Stage,
		"error_class": ErrorClass(err),
	}
	event.Fingerprint = []string{"worker_job_failure", ctx.Stage, ErrorClass(err)}
	event.Contexts = map[string]sentry.Context{
		"job": {
			"job_id":       ctx.JobID,
			"input_file":   RedactPath(ctx.InputPath),
			"packet_count": ctx.PacketCount,
			"flow_count":   ctx.FlowCount,
		},
		"worker": {
			"worker_id": ctx.WorkerID,
			"stage":     ctx.Stage,
		},
	}
	return sentry.CaptureEvent(event)
}

func routeMethod(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Method
}
