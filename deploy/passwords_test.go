package deploy

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// This repository is public, so a password written in it protects nothing.
func TestComposeHasNoDefaultPasswords(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Environment []string `yaml:"environment"`
			Command     any      `yaml:"command"`
		} `yaml:"services"`
	}
	file := readFile(t, filepath.Join("..", "docker-compose.yaml"))
	if err := yaml.Unmarshal(file, &compose); err != nil {
		t.Fatal(err)
	}

	// With ":?", Compose stops and says which one is missing.
	required := regexp.MustCompile(`^\$\{(DB|REDIS|GRAFANA)_PASSWORD:\?[^}]+\}$`)
	for service, cfg := range compose.Services {
		for _, variable := range cfg.Environment {
			name, value, _ := strings.Cut(variable, "=")
			if strings.Contains(name, "PASSWORD") && !required.MatchString(value) {
				t.Errorf("%s sets %s=%s, want a required value from .env", service, name, value)
			}
		}
	}

	for service, name := range map[string]string{
		"forensics": "DB_PASSWORD", "worker": "DB_PASSWORD", "postgres": "POSTGRES_PASSWORD", "grafana": "GF_SECURITY_ADMIN_PASSWORD",
	} {
		if !hasVariable(compose.Services[service].Environment, name) {
			t.Errorf("%s does not set %s", service, name)
		}
	}
	for _, service := range []string{"forensics", "worker"} {
		if !hasVariable(compose.Services[service].Environment, "REDIS_PASSWORD") {
			t.Errorf("%s does not set REDIS_PASSWORD", service)
		}
	}

	command, _ := compose.Services["redis"].Command.([]any)
	i := slices.Index(command, any("--requirepass"))
	if i < 0 || i+1 >= len(command) || !required.MatchString(command[i+1].(string)) {
		t.Errorf("redis runs %v, want --requirepass with a required value from .env", command)
	}
}

func hasVariable(environment []string, name string) bool {
	return slices.ContainsFunc(environment, func(variable string) bool {
		return strings.HasPrefix(variable, name+"=")
	})
}

func TestConfigFileHasNoDefaultPasswords(t *testing.T) {
	var cfg struct {
		Postgres struct {
			Password string `yaml:"password"`
		} `yaml:"postgres"`
		Redis struct {
			Password string `yaml:"password"`
		} `yaml:"redis"`
	}
	if err := yaml.Unmarshal(readFile(t, filepath.Join("..", "config", "config.yaml")), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Postgres.Password != "" || cfg.Redis.Password != "" {
		t.Error("config.yaml has a default password")
	}
}
