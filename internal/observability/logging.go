package observability

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

type correlationContextKey string

const (
	requestIDContextKey correlationContextKey = "request_id"
	traceIDContextKey   correlationContextKey = "trace_id"
)

var (
	unixFilePathPattern      = regexp.MustCompile(`(?:/[A-Za-z0-9._~@%+\-=]+)+\.[A-Za-z0-9]+`)
	windowsFilePathPattern   = regexp.MustCompile(`[A-Za-z]:\\(?:[^\\\s:]+\\)*[^\\\s:]+\.[A-Za-z0-9]+`)
	secretAssignmentPattern  = regexp.MustCompile(`(?i)(api[_-]?key|token|password|secret|dsn)=([^\s,;]+)`)
	secretCredentialPattern  = regexp.MustCompile(`(?i)sk-(?:ant-)?[A-Za-z0-9_-]+|wm_[0-9a-f]{8}_[0-9a-f]+`)
	redactablePathFieldNames = map[string]struct{}{
		"file":        {},
		"path":        {},
		"input_path":  {},
		"output_path": {},
		"output":      {},
	}
	secretFieldNames = map[string]struct{}{
		"api_key":  {},
		"token":    {},
		"password": {},
		"secret":   {},
		"dsn":      {},
		"payload":  {},
		"evidence": {},
	}
)

func NewCorrelationID() string {
	return uuid.NewString()
}

func WithCorrelationIDs(ctx context.Context, requestID string, traceID string) context.Context {
	if requestID == "" {
		requestID = NewCorrelationID()
	}
	if traceID == "" {
		traceID = NewCorrelationID()
	}
	ctx = context.WithValue(ctx, requestIDContextKey, requestID)
	return context.WithValue(ctx, traceIDContextKey, traceID)
}

func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(requestIDContextKey).(string); ok {
		return v
	}
	return ""
}

func TraceID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(traceIDContextKey).(string); ok {
		return v
	}
	return ""
}

func ConfigureDefaultLogger(w io.Writer, format string, level string) {
	slog.SetDefault(slog.New(NewLogHandler(w, format, parseLogLevel(level))))
}

func NewLogHandler(w io.Writer, format string, level slog.Leveler) slog.Handler {
	opts := &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactLogAttr,
	}
	if strings.EqualFold(format, "text") {
		return slog.NewTextHandler(w, opts)
	}
	return slog.NewJSONHandler(w, opts)
}

func parseLogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func redactLogAttr(groups []string, attr slog.Attr) slog.Attr {
	key := strings.ToLower(attr.Key)
	if _, ok := secretFieldNames[key]; ok {
		attr.Value = slog.StringValue("[redacted]")
		return attr
	}
	if _, ok := redactablePathFieldNames[key]; ok {
		if value, ok := attrValueString(attr.Value); ok {
			attr.Value = slog.StringValue(RedactPath(value))
			return attr
		}
	}

	if value, ok := attrValueString(attr.Value); ok {
		attr.Value = slog.StringValue(RedactString(value))
	}
	return attr
}

func attrValueString(value slog.Value) (string, bool) {
	switch value.Kind() {
	case slog.KindString:
		return value.String(), true
	case slog.KindAny:
		switch v := value.Any().(type) {
		case error:
			return v.Error(), true
		case string:
			return v, true
		}
	}
	return "", false
}

func RedactPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	base := filepath.Base(strings.ReplaceAll(path, `\`, `/`))
	if base == "." || base == string(filepath.Separator) {
		return "[redacted_path]"
	}
	return base
}

func RedactString(value string) string {
	value = secretCredentialPattern.ReplaceAllString(value, "[redacted]")
	value = secretAssignmentPattern.ReplaceAllString(value, "$1=[redacted]")
	value = unixFilePathPattern.ReplaceAllStringFunc(value, RedactPath)
	value = windowsFilePathPattern.ReplaceAllStringFunc(value, RedactPath)
	return value
}

func ErrorClass(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "permission"):
		return "permission_denied"
	case strings.Contains(msg, "not found"), strings.Contains(msg, "no such file"):
		return "not_found"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"):
		return "timeout"
	case strings.Contains(msg, "connect"), strings.Contains(msg, "connection"):
		return "connection_error"
	case strings.Contains(msg, "parse"), strings.Contains(msg, "invalid"):
		return "invalid_input"
	default:
		return "error"
	}
}
