# Changelog

## Unreleased

### 2026-05-08 - O2 Metrics Dashboards Alerts And SLOs

What:
- Implemented scoped O2 Prometheus collectors for API requests, job lifecycle events, parser/enrichment work, queue and worker state, dependency latency/errors, threat-intel cache hits/misses, and SSE stream activity.
- Wired metrics into the Go API, Redis queue publish/consume and health paths, parser, enrichment pipeline, threat-intel client, and worker lifecycle logging path.
- Added source-controlled Prometheus alert rules and Grafana datasource/dashboard provisioning.
- Added starter dashboards for API, jobs/workers, parser/enrichment, dependencies, AI agents, delivery, and logs.
- Added initial SLO documentation and runbook triage commands.
- Left auth/rate, delivery, AI-agent runtime metrics, typed SSE progress, and durable retry/dead-letter transition counters as documented follow-up work because those runtime features are not implemented yet.

Where:
- `internal/observability/metrics.go`
- `internal/observability/metrics_test.go`
- `internal/api/server.go`
- `internal/queue/redis.go`
- `internal/queue/health.go`
- `internal/parser/pcap.go`
- `internal/enrichment/pipeline.go`
- `internal/enrichment/threatintel.go`
- `cmd/forensics/main.go`
- `deploy/observability_config_test.go`
- `deploy/prometheus.yml`
- `deploy/prometheus/rules/wiremind-alerts.yml`
- `deploy/grafana/provisioning/datasources/datasources.yml`
- `deploy/grafana/provisioning/dashboards/dashboards.yml`
- `deploy/grafana/dashboards/*.json`
- `docker-compose.yaml`
- `docs/OBSERVABILITY_SLOS.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/RUNBOOK.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/ARCHITECTURE.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `go.mod`
- `go.sum`

When:
- 2026-05-08

Why:
- O2 required measurable service, job, parser, queue, dependency, and SSE signals before relying on dashboards and alerts.
- Operators needed source-controlled Prometheus/Grafana assets and concrete SLO/triage documentation instead of ad hoc UI setup.
- Tests needed isolated Prometheus registries to prevent duplicate global registration failures.

How:
- Ran parallel Codex explorer agents for Go metrics and dashboard/alert/SLO planning.
- Added failing `prometheus/testutil` coverage for O2 collectors and failing deploy config tests for Prometheus rules, Grafana provisioning, dashboard JSON, Compose mounts, and SLO docs.
- Implemented a reusable `internal/observability` metrics package with bounded labels and no `job_id`, raw IP, domain, or path labels.
- Replaced API-global metric registration with scoped collectors and wired runtime paths to emit O2 signals.
- Added Prometheus rule loading, Grafana provisioning mounts, starter dashboards, alert rules, SLO docs, and runbook smoke/triage commands.
- Ran `go test ./internal/observability ./deploy` and `go test ./internal/api ./internal/queue ./config`; parser/enrichment broader package checks remain blocked by missing local `pcap.h`.

### 2026-05-08 - Observability Roadmap Gap Audit

What:
- Audited the known gaps in `docs/OBSERVABILITY_ROADMAP.md`.
- Clarified service-baseline versus production-ready observability wording for logging, Sentry, Promtail/Loki, Grafana, Jaeger, and AI budget drills.
- Documented the concrete Promtail mismatch between `/var/log` scraping and current Compose/container log behavior.
- Synced Phase 8 and runbook language so completed checkboxes do not imply unimplemented O2/O3/O4 telemetry has landed.

Where:
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/PHASE8.md`
- `docs/RUNBOOK.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- The roadmap needed a sharper list of known observability gaps before future implementation agents pick O2-O8 work.
- Phase status needed to distinguish Docker service availability from verified metrics, dashboards, log shipping, traces, Sentry capture, and cost telemetry.

How:
- Ran two parallel Codex explorer agents to inspect observability gaps and documentation/changelog conventions.
- Compared the roadmap against `deploy/prometheus.yml`, `deploy/promtail.yml`, `docker-compose.yaml`, `docs/PHASE8.md`, `docs/PHASE9.md`, and `docs/RUNBOOK.md`.
- Updated Markdown only; no runtime behavior, OpenAPI contract, Go, Python, Docker, or generated files changed.

### 2026-05-08 - O1 Runtime Health And Readiness

What:
- Implemented the O1 `/health` response with aggregate `up|degraded|down` status, timestamp, Postgres and Redis status/latency/error details, queue depth, in-flight/retry/dead-letter counts, oldest queued job age, active/stale worker counts, worker metadata, disk free-space checks, and component error reasons.
- Added Redis queue health helpers and worker heartbeat summaries.
- Registered periodic worker heartbeats from `forensics worker` with worker ID, hostname, PID, status, current job, and last update time.
- Updated the OpenAPI health contract and observability docs to mark O1 complete while leaving durable ack/retry/dead-letter queue semantics for later worker reliability work.

Where:
- `internal/api/health.go`
- `internal/api/server.go`
- `internal/api/server_test.go`
- `internal/queue/health.go`
- `internal/queue/redis_test.go`
- `cmd/forensics/main.go`
- `docs/openapi.yaml`
- `docs/API_PLAN.md`
- `docs/ARCHITECTURE.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_TASK_PROMPTS.md`

When:
- 2026-05-08

Why:
- O1 required actionable runtime readiness for API operators before adding richer metrics, dashboards, alerts, and tracing.
- Worker scaling work needs a health surface that can distinguish Redis availability, pending backlog, active workers, stale workers, and low disk conditions.

How:
- Added failing API/OpenAPI and queue tests first for DB/Redis failure, zero/stale workers, low disk, queue counts, oldest queued job age, and aggregate status.
- Added a typed health response builder with injectable disk checks for deterministic tests.
- Extended the API queue dependency to expose queue health while preserving job submission behavior.
- Used Redis list lengths and worker heartbeat keys for O1 state without claiming durable retry/dead-letter semantics are complete.
- Ran `go test ./internal/api ./internal/queue ./config`; `go test ./...` is blocked in this environment by missing `pcap.h`.

### 2026-05-08 - O0 Observability Contract And Baseline

What:
- Reconciled the O0 observability contract for `/health`, `/metrics`, `/api/v1/jobs`, and `/api/v1/jobs/{id}/stream`.
- Locked the SSE baseline to data-only raw `Job` JSON snapshots.
- Documented the Prometheus cardinality rule that `job_id` must not be used as a metric label.
- Added root OpenAPI documentation for `/health` and `/metrics`.
- Kept API/store focused tests independent from the live-capture libpcap dependency.

Where:
- `internal/api/server.go`
- `internal/api/server_test.go`
- `internal/models/enriched.go`
- `internal/enrichment/pipeline.go`
- `internal/enrichment/pipeline_test.go`
- `internal/store/postgres.go`
- `internal/store/postgres_test.go`
- `docs/openapi.yaml`
- `docs/API_PLAN.md`
- `docs/PHASE8.md`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`

When:
- 2026-05-08

Why:
- O0 required the documented observability contract to match runtime behavior before adding richer O1/O2 telemetry.
- The required `go test ./internal/api ./internal/store` checks should not require libpcap headers because they do not exercise live packet capture.

How:
- Added failing API/OpenAPI contract tests first.
- Extracted API route registration into a reusable testable router.
- Moved `EnrichedResult` to `internal/models` and narrowed the API dependency on enrichment to an IOC updater interface.
- Skipped Postgres advisory-lock SQL for non-Postgres test databases.
- Updated OpenAPI and Markdown docs after the focused API test passed.
