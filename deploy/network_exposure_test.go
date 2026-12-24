package deploy

import (
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The API has no login and the databases use default passwords, so nothing may be
// reachable from other machines.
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
