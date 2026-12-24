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

func TestAPIKeysRequiredVariable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("log_level: info\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Anything but a clear "no" turns the check on. A typo must not leave the API open.
	for value, want := range map[string]bool{"": false, "false": false, "0": false, "true": true, "1": true, "yes": true, "ture": true} {
		t.Setenv("API_KEYS_REQUIRED", value)
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.APIKeysRequired != want {
			t.Errorf("%q: expected %v", value, want)
		}
	}
}

func TestJobFolderVariablesReplaceTheConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("job_input_dirs: [./data]\njob_output_dirs: [./old]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JOB_INPUT_DIRS", "/captures, ./data")
	t.Setenv("JOB_OUTPUT_DIRS", "/cases")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/captures", "./data"}; !reflect.DeepEqual(cfg.JobInputDirs, want) {
		t.Errorf("input folders: expected %v, got %v", want, cfg.JobInputDirs)
	}
	if want := []string{"/cases"}; !reflect.DeepEqual(cfg.JobOutputDirs, want) {
		t.Errorf("output folders: expected %v, got %v", want, cfg.JobOutputDirs)
	}
}
