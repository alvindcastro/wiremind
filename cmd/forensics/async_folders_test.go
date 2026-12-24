package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wiremind/internal/queue"
)

// The worker would refuse these jobs. The person hears it at once instead.
func TestParseAsyncRefusesOtherFolders(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("output_dir: ./output\nredis: {enabled: true, host: 127.0.0.1, port: 1}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldFile, oldOutput, oldAsync := flagConfig, flagFile, flagOutput, flagAsync
	t.Cleanup(func() { flagConfig, flagFile, flagOutput, flagAsync = oldConfig, oldFile, oldOutput, oldAsync })
	flagConfig, flagAsync = config, true

	flagFile, flagOutput = "/etc/passwd", "./output"
	if err := runParse(parseCmd, nil); !errors.Is(err, queue.ErrInputFolder) {
		t.Errorf("got %v, want %v", err, queue.ErrInputFolder)
	}
	// --output must not make its own folder an allowed one.
	flagFile, flagOutput = "data/a.pcap", "/root/config"
	if err := runParse(parseCmd, nil); !errors.Is(err, queue.ErrOutputFolder) {
		t.Errorf("got %v, want %v", err, queue.ErrOutputFolder)
	}
}
