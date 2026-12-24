package deploy

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Compose runs several workers with --scale. A plain "worker" target would reach a
// different one each time, so Prometheus looks up every address behind the name.
func TestPrometheusScrapesEveryWorker(t *testing.T) {
	var cfg struct {
		ScrapeConfigs []struct {
			JobName string `yaml:"job_name"`
			DNS     []struct {
				Names []string `yaml:"names"`
				Type  string   `yaml:"type"`
				Port  int      `yaml:"port"`
			} `yaml:"dns_sd_configs"`
		} `yaml:"scrape_configs"`
	}
	if err := yaml.Unmarshal(readFile(t, "prometheus.yml"), &cfg); err != nil {
		t.Fatal(err)
	}
	for _, job := range cfg.ScrapeConfigs {
		if job.JobName != "wiremind-worker" {
			continue
		}
		if len(job.DNS) != 1 || len(job.DNS[0].Names) != 1 || job.DNS[0].Names[0] != "worker" || job.DNS[0].Type != "A" || job.DNS[0].Port != 8766 {
			t.Fatalf("expected the workers to be found by name on port 8766, got %+v", job.DNS)
		}
		// Inside a container, 127.0.0.1 would hide the page from Prometheus.
		if !strings.Contains(string(readFile(t, filepath.Join("..", "Dockerfile"))), "ENV WORKER_METRICS_ADDR=0.0.0.0:8766") {
			t.Fatal("expected the image to set WORKER_METRICS_ADDR=0.0.0.0:8766")
		}
		return
	}
	t.Fatal("prometheus.yml does not scrape the worker")
}

// The API and each worker count packets separately, so a panel has to add them up.
func TestPanelsAddUpTheWorkers(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("grafana", "dashboards", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no dashboards found: %v", err)
	}
	checked := 0
	for _, file := range files {
		var dashboard struct {
			Panels []struct {
				Title   string `json:"title"`
				Targets []struct {
					Expr string `json:"expr"`
				} `json:"targets"`
			} `json:"panels"`
		}
		if err := json.Unmarshal(readFile(t, file), &dashboard); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, panel := range dashboard.Panels {
			for _, target := range panel.Targets {
				if !strings.Contains(target.Expr, "wiremind_parser_") && !strings.Contains(target.Expr, "wiremind_jobs_") {
					continue
				}
				checked++
				if !strings.Contains(target.Expr, "sum") {
					t.Errorf("%s, %q does not add up the workers: %s", filepath.Base(file), panel.Title, target.Expr)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no panel uses the worker's numbers; the test no longer checks anything")
	}
}
