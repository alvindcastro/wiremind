package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Appending would keep a "*" from the file, so the variable could never restrict
// anything.
func TestCORSVariableReplacesTheConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("cors:\n  allowed_origins: [\"*\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORS_ALLOWED_ORIGINS", "http://a.example, http://b.example")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"http://a.example", "http://b.example"}; !reflect.DeepEqual(cfg.CORS.AllowedOrigins, want) {
		t.Fatalf("expected %v, got %v", want, cfg.CORS.AllowedOrigins)
	}
}
