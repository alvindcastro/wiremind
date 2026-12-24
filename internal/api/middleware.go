package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/propagation"
	"wiremind/internal/observability"
)

const (
	requestIDHeader = "X-Request-ID"
	traceIDHeader   = "X-Trace-ID"
)

func correlationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get(requestIDHeader)
		if requestID == "" {
			requestID = observability.NewCorrelationID()
		}
		traceID := r.Header.Get(traceIDHeader)
		if traceID == "" {
			traceID = observability.NewCorrelationID()
		}

		w.Header().Set(requestIDHeader, requestID)
		w.Header().Set(traceIDHeader, traceID)

		ctx := observability.ExtractTraceContext(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx = observability.WithCorrelationIDs(ctx, requestID, traceID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		by := &caller{}
		r = r.WithContext(context.WithValue(r.Context(), callerContextKey{}, by))

		next.ServeHTTP(rw, r)

		route := routePattern(r)
		attrs := []any{
			"request_id", observability.RequestID(r.Context()),
			"trace_id", observability.TraceID(r.Context()),
			"method", r.Method,
			"route", route,
			"status", rw.status,
			"latency_ms", float64(time.Since(start).Microseconds()) / 1000,
			"stage", "api",
		}
		if by.keyName != "" {
			attrs = append(attrs, "key_name", by.keyName, "key_id", by.keyID)
		}
		if rw.status >= http.StatusInternalServerError {
			attrs = append(attrs, "error_class", "http_5xx")
			slog.Error("http_request", attrs...)
			return
		}
		slog.Info("http_request", attrs...)
	})
}

func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				route := routePattern(r)
				observability.CaptureAPIPanic(r.Context(), r, route, recovered)
				slog.Error("api panic recovered",
					"request_id", observability.RequestID(r.Context()),
					"trace_id", observability.TraceID(r.Context()),
					"method", r.Method,
					"route", route,
					"stage", "api",
					"error_class", "panic",
					"err", recovered,
				)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func routePattern(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.Pattern != "" {
		return r.Pattern
	}
	return r.Method + " " + r.URL.Path
}
