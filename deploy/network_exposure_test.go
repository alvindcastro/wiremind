package deploy

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// API keys are optional and some services have no login, so nothing may be reachable from
// other machines.
func TestComposePublishesPortsOnThisMachineOnly(t *testing.T) {
	published := 0
	for _, name := range []string{"docker-compose.yaml", "docker-compose.override.yaml"} {
		var compose struct {
			Services map[string]struct {
				Ports []string `yaml:"ports"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(readFile(t, filepath.Join("..", name)), &compose); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for service, cfg := range compose.Services {
			for _, port := range cfg.Ports {
				published++
				if !strings.HasPrefix(port, "127.0.0.1:") {
					t.Errorf("%s: %s publishes %q on every network interface", name, service, port)
				}
			}
		}
	}
	if published == 0 {
		t.Fatal("found no published ports; the test no longer checks anything")
	}
}

// Inside a container, 127.0.0.1 would hide the API from the other services.
func TestImageListensForOtherContainers(t *testing.T) {
	if !strings.Contains(string(readFile(t, filepath.Join("..", "Dockerfile"))), "ENV TOOL_SERVER_HOST=0.0.0.0") {
		t.Fatal("expected the image to set TOOL_SERVER_HOST=0.0.0.0")
	}
}

// Compose reads .env, but a container sees only the variables listed for it.
func TestComposePassesSettingsToTheContainers(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Environment []string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(readFile(t, filepath.Join("..", "docker-compose.yaml")), &compose); err != nil {
		t.Fatal(err)
	}
	// Empty when not set, so the program keeps its default.
	for service, names := range map[string][]string{
		"forensics": {"CORS_ALLOWED_ORIGINS", "API_KEYS_REQUIRED", "JOB_INPUT_DIRS", "JOB_OUTPUT_DIRS"},
		"worker":    {"JOB_INPUT_DIRS", "JOB_OUTPUT_DIRS"},
		"agents":    {"WIREMIND_API_KEY"},
	} {
		for _, name := range names {
			if want := name + "=${" + name + ":-}"; !slices.Contains(compose.Services[service].Environment, want) {
				t.Errorf("expected the %s service to set %s", service, want)
			}
		}
	}
}
