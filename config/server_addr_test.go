package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAPIListensOnThisMachineUnlessToldOtherwise(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	load := func(yaml string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.ToolServerAddr()
	}

	t.Setenv("TOOL_SERVER_HOST", "")
	t.Setenv("TOOL_SERVER_PORT", "")
	if got := load("tool_server_port: 8765"); got != "127.0.0.1:8765" {
		t.Errorf("default: got %s", got)
	}
	if got := load("tool_server_host: 10.0.0.5\ntool_server_port: 9000"); got != "10.0.0.5:9000" {
		t.Errorf("config file: got %s", got)
	}
	t.Setenv("TOOL_SERVER_HOST", "0.0.0.0")
	if got := load("tool_server_host: 10.0.0.5\ntool_server_port: 8765"); got != "0.0.0.0:8765" {
		t.Errorf("environment: got %s", got)
	}
}
