package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTracingConfigFromYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
output_dir: "./output"
log_level: "info"
tool_server_port: 8765
tracing:
  enabled: false
  service_name: "wiremind-api"
  otlp_endpoint: "http://localhost:4318/v1/traces"
  sample_ratio: 0.25
`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("OTEL_ENABLED", "true")
	t.Setenv("OTEL_SERVICE_NAME", "wiremind-test")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://jaeger:4318/v1/traces")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.75")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	if !cfg.Tracing.Enabled {
		t.Fatal("expected tracing enabled from env override")
	}
	if cfg.Tracing.ServiceName != "wiremind-test" {
		t.Fatalf("expected service name override, got %q", cfg.Tracing.ServiceName)
	}
	if cfg.Tracing.OTLPEndpoint != "http://jaeger:4318/v1/traces" {
		t.Fatalf("expected OTLP endpoint override, got %q", cfg.Tracing.OTLPEndpoint)
	}
	if cfg.Tracing.SampleRatio != 0.75 {
		t.Fatalf("expected sample ratio override, got %f", cfg.Tracing.SampleRatio)
	}
}
