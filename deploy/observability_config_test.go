package deploy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPrometheusConfigLoadsO2AlertRules(t *testing.T) {
	data := readFile(t, "prometheus.yml")
	var cfg struct {
		RuleFiles     []string `yaml:"rule_files"`
		ScrapeConfigs []struct {
			JobName string `yaml:"job_name"`
		} `yaml:"scrape_configs"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse prometheus config: %v", err)
	}

	if !contains(cfg.RuleFiles, "/etc/prometheus/rules/*.yml") {
		t.Fatalf("expected prometheus.yml to load /etc/prometheus/rules/*.yml, got %+v", cfg.RuleFiles)
	}
	if len(cfg.ScrapeConfigs) == 0 || cfg.ScrapeConfigs[0].JobName != "wiremind-api" {
		t.Fatalf("expected wiremind-api scrape config, got %+v", cfg.ScrapeConfigs)
	}

	alerts := readFile(t, filepath.Join("prometheus", "rules", "wiremind-alerts.yml"))
	var ruleFile struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(alerts, &ruleFile); err != nil {
		t.Fatalf("parse alert rules: %v", err)
	}
	if len(ruleFile.Groups) == 0 || len(ruleFile.Groups[0].Rules) == 0 {
		t.Fatalf("expected at least one alert rule group")
	}
	for _, alert := range []string{
		"WiremindAPIDown",
		"WiremindHighAPIErrorRate",
		"WiremindHighAPILatency",
		"WiremindDependencyDegraded",
		"WiremindNoActiveWorkers",
		"WiremindQueueBacklogOld",
		"WiremindDeadLetterJobsPresent",
		"WiremindSSEErrors",
		"WiremindAuthFailureSpike",
		"WiremindRateLimitSpike",
		"WiremindAIBudgetExhaustionSpike",
		"WiremindDeliveryFailures",
	} {
		if !strings.Contains(string(alerts), "alert: "+alert) {
			t.Fatalf("expected alert rule %s", alert)
		}
	}
}

func TestGrafanaProvisioningAndDashboardsAreSourceControlled(t *testing.T) {
	datasources := readFile(t, filepath.Join("grafana", "provisioning", "datasources", "datasources.yml"))
	for _, required := range []string{
		"name: Prometheus",
		"type: prometheus",
		"url: http://prometheus:9090",
		"name: Loki",
		"type: loki",
		"url: http://loki:3100",
	} {
		if !strings.Contains(string(datasources), required) {
			t.Fatalf("expected Grafana datasource provisioning to include %q", required)
		}
	}

	dashboards := readFile(t, filepath.Join("grafana", "provisioning", "dashboards", "dashboards.yml"))
	if !strings.Contains(string(dashboards), "/var/lib/grafana/dashboards") {
		t.Fatalf("expected dashboard provider to read /var/lib/grafana/dashboards")
	}

	for _, path := range []string{
		filepath.Join("grafana", "dashboards", "wiremind-api.json"),
		filepath.Join("grafana", "dashboards", "wiremind-jobs-workers.json"),
		filepath.Join("grafana", "dashboards", "wiremind-parser-enrichment.json"),
		filepath.Join("grafana", "dashboards", "wiremind-dependencies.json"),
		filepath.Join("grafana", "dashboards", "wiremind-ai-agents.json"),
		filepath.Join("grafana", "dashboards", "wiremind-delivery.json"),
		filepath.Join("grafana", "dashboards", "wiremind-logs.json"),
		filepath.Join("grafana", "dashboards", "wiremind-resource-visibility.json"),
	} {
		assertDashboardJSON(t, path)
	}

	logsDashboard := string(readFile(t, filepath.Join("grafana", "dashboards", "wiremind-logs.json")))
	for _, required := range []string{
		`{service=~\"forensics|worker\"}`,
		`\"level\\\":\\\"ERROR\\\"`,
		`{service=\"worker\"}`,
		`\\\"job_id\\\"`,
	} {
		if !strings.Contains(logsDashboard, required) {
			t.Fatalf("expected logs dashboard to query O3 Docker stdout JSON logs with %q", required)
		}
	}

	deliveryDashboard := string(readFile(t, filepath.Join("grafana", "dashboards", "wiremind-delivery.json")))
	for _, required := range []string{
		"wiremind_delivery_attempts_total",
		"wiremind_delivery_duration_seconds_bucket",
		"wiremind_delivery_hitl_pending",
		"wiremind_delivery_failures_total",
		"wiremind_delivery_hitl_decisions_total",
	} {
		if !strings.Contains(deliveryDashboard, required) {
			t.Fatalf("expected delivery dashboard to query O7 metric %q", required)
		}
	}
}

func TestComposeMountsO2PrometheusAndGrafanaProvisioning(t *testing.T) {
	compose := string(readFile(t, filepath.Join("..", "docker-compose.yaml")))
	for _, required := range []string{
		"./deploy/prometheus/rules:/etc/prometheus/rules:ro",
		"./deploy/grafana/provisioning:/etc/grafana/provisioning:ro",
		"./deploy/grafana/dashboards:/var/lib/grafana/dashboards:ro",
	} {
		if !strings.Contains(compose, required) {
			t.Fatalf("expected docker-compose.yaml to mount %s", required)
		}
	}
}

func TestO6ResourceVisibilityProvisioning(t *testing.T) {
	prometheus := string(readFile(t, "prometheus.yml"))
	for _, required := range []string{
		"job_name: 'cadvisor'",
		"targets: ['cadvisor:8080']",
	} {
		if !strings.Contains(prometheus, required) {
			t.Fatalf("expected prometheus.yml to include O6 cAdvisor scrape config %q", required)
		}
	}

	datasources := string(readFile(t, filepath.Join("grafana", "provisioning", "datasources", "datasources.yml")))
	for _, required := range []string{
		"name: Pyroscope",
		"type: grafana-pyroscope-datasource",
		"url: http://pyroscope:4040",
	} {
		if !strings.Contains(datasources, required) {
			t.Fatalf("expected Grafana datasource provisioning to include %q", required)
		}
	}

	resourceDashboard := string(readFile(t, filepath.Join("grafana", "dashboards", "wiremind-resource-visibility.json")))
	for _, required := range []string{
		"container_cpu_usage_seconds_total",
		"container_memory_working_set_bytes",
		"wiremind_parser_duration_seconds_bucket",
		"wiremind_enrichment_duration_seconds_bucket",
		"wiremind_jobs_lifecycle_total",
	} {
		if !strings.Contains(resourceDashboard, required) {
			t.Fatalf("expected resource dashboard to include %q", required)
		}
	}

	compose := string(readFile(t, filepath.Join("..", "docker-compose.yaml")))
	for _, required := range []string{
		"PROFILING_ENABLED=${PROFILING_ENABLED:-false}",
		"cadvisor:",
		"gcr.io/cadvisor/cadvisor:latest",
		"pyroscope:",
		"grafana/pyroscope:latest",
		"4040:4040",
	} {
		if !strings.Contains(compose, required) {
			t.Fatalf("expected docker-compose.yaml to include O6 service config %q", required)
		}
	}
}

func TestDockerfileBuildsForensicsPackage(t *testing.T) {
	dockerfile := string(readFile(t, filepath.Join("..", "Dockerfile")))
	if !strings.Contains(dockerfile, "RUN go build -o wiremind ./cmd/forensics") {
		t.Fatalf("expected Dockerfile to build the cmd/forensics package so all main-package files are included")
	}
	if strings.Contains(dockerfile, "RUN go build -o wiremind ./cmd/forensics/main.go") {
		t.Fatalf("Dockerfile must not build only main.go because sibling package files would be omitted")
	}
}

func TestPromtailUsesDockerStdoutIngestionForWiremindServices(t *testing.T) {
	promtail := string(readFile(t, "promtail.yml"))
	for _, required := range []string{
		"job_name: docker-containers",
		"docker_sd_configs:",
		"host: unix:///var/run/docker.sock",
		"__meta_docker_container_label_com_docker_compose_service",
		"regex: forensics|worker|agents",
		"target_label: container",
		"target_label: service",
	} {
		if !strings.Contains(promtail, required) {
			t.Fatalf("expected promtail docker stdout ingestion to include %q", required)
		}
	}
	if strings.Contains(promtail, "__path__: /var/log/wiremind/*.log") {
		t.Fatalf("promtail should not rely on unproven /var/log/wiremind app log files")
	}

	compose := string(readFile(t, filepath.Join("..", "docker-compose.yaml")))
	if !strings.Contains(compose, "/var/run/docker.sock:/var/run/docker.sock:ro") {
		t.Fatalf("expected promtail to mount Docker socket read-only for stdout discovery")
	}
}

func TestSLODocumentDefinesO2Targets(t *testing.T) {
	doc := string(readFile(t, filepath.Join("..", "docs", "OBSERVABILITY_SLOS.md")))
	for _, required := range []string{
		"API Availability",
		"Job Completion Success",
		"Queue Latency",
		"Parse Throughput",
		"Agent And Report Latency",
		"Delivery Completion",
	} {
		if !strings.Contains(doc, required) {
			t.Fatalf("expected SLO document to define %q", required)
		}
	}
}

func assertDashboardJSON(t *testing.T, path string) {
	t.Helper()
	data := readFile(t, path)
	var dashboard struct {
		Title  string `json:"title"`
		UID    string `json:"uid"`
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(data, &dashboard); err != nil {
		t.Fatalf("parse dashboard %s: %v", path, err)
	}
	if dashboard.Title == "" || dashboard.UID == "" {
		t.Fatalf("dashboard %s must include title and uid", path)
	}
	if len(dashboard.Panels) == 0 {
		t.Fatalf("dashboard %s must include at least one panel", path)
	}
	hasQuery := false
	for _, panel := range dashboard.Panels {
		if panel.Title == "" {
			t.Fatalf("dashboard %s has untitled panel", path)
		}
		for _, target := range panel.Targets {
			if strings.TrimSpace(target.Expr) != "" {
				hasQuery = true
			}
		}
	}
	if !hasQuery {
		t.Fatalf("dashboard %s must include at least one Prometheus or Loki query", path)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
