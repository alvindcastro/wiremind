# Observability Roadmap

This is the canonical observability track for Wiremind. It turns the Phase 8
observability baseline into future TDD-first hardening tasks across the Go API,
worker, queue, Python agents, delivery automation, dashboards, and operations.

All future code tasks in this file must follow [TDD_RULES.md](TDD_RULES.md).
Unchecked sections are planning only; checked sections document implemented
behavior and source-controlled operational assets.

## Current Baseline

- [x] `/metrics` exists for API request count/duration plus O2 job, queue,
      parser, enrichment, dependency, threat-intel cache, and SSE metrics. The worker
      serves its own since 2026-12-24. Before that, the numbers of queued jobs never
      reached Prometheus.
- [x] `/health` exists.
- [x] Go has `slog` wiring in some paths and Python has a `structlog` logger setup.
- [x] Sentry SDK/config baseline exists for Go/Python error reporting.
- [x] Docker Compose includes service baselines for Prometheus, Grafana, Jaeger, Loki, and Promtail.
- [x] SSE exists for job status streaming.

Known gaps to close before calling observability production-grade:

- [x] `/health` must evolve beyond the O0 baseline into Postgres, Redis, queue depth, active workers, stale workers, disk, status, and degraded/down reasons.
- [x] SSE route has active stream, duration, emitted event, disconnect, and error metrics.
- [ ] SSE route still needs typed progress semantics beyond the raw-Job snapshot baseline; the current snapshot now emits immediately on connect.
- [ ] Redis queue still needs durable ack/retry/dead-letter transition semantics before worker scaling can be fully trusted.
- [x] Worker failures now emit structured failure logs, Sentry events, low-cardinality error classes, and failed job status updates when Postgres is available. Durable ack/retry/dead-letter queue transitions remain future worker reliability work.
- [x] Promtail/log paths match the selected ingestion path: Promtail uses Docker stdout discovery through the read-only Docker socket and keeps `forensics`, `worker`, and `agents` container logs.
- [x] Concrete Loki gap resolved for Compose config: Docker stdout is the canonical O3 ingestion path instead of unproven mounted `/var/log/wiremind/*.log` files.
- [x] Grafana dashboards, datasource provisioning, and Prometheus alert rules have source-controlled O2 definitions.
- [x] OpenTelemetry spans now cover the verifiable API -> queue -> worker -> parser -> enrichment -> persistence -> Python agent flow.
- [x] Python AI agents now have O5 local eval helpers, normalized finding envelopes,
      deterministic trace events, tool-call telemetry, cost/budget event
      scaffolding, fallback metadata, confidence calibration metrics, and AI
      Sentry context helpers. Live model-provider execution, durable API/UI run
      history, and Prometheus/Grafana AI cost panels remain future integration work.
- [x] O7 adds the backend delivery observability contract n8n needs: workflow run IDs, delivery attempts, HITL state, artifact paths, API logs, metrics, and Grafana panels.

## O0 - Contract And Baseline

Goal: make the documented observability contract match runtime behavior before adding more telemetry.

- [x] Verify `docs/openapi.yaml`, API handlers, runbook examples, and phase docs agree on `/health`, `/metrics`, `/api/v1/jobs`, and `/api/v1/jobs/{id}/stream`.
- [x] Decide whether SSE emits raw `Job` snapshots or typed progress events: O0 keeps raw `Job` snapshots as data-only SSE; typed `queued`, `claimed`, `parsing`, `enriching`, `writing`, `persisted`, `completed`, and `failed` events are future O2 work.
- [x] Define `/health` O0 schema: aggregate `status` and optional `postgres` state. Redis, `queue_depth`, `active_workers`, `stale_workers`, `disk`, and full `up|degraded|down` aggregation were added in O1.
- [x] Define cardinality rules: no `job_id` Prometheus labels; use logs, traces, and SSE for per-job IDs.
- [x] Define observability ownership: metrics names, dashboard ownership, runbook checks, alert response.

O0 ownership baseline:

| Area | Owner | Source of truth | Response path |
|---|---|---|---|
| API metric names and labels | Go runtime/API owner | `internal/api/server.go`, `docs/openapi.yaml` | Code review plus O2 metric tests before new labels |
| Dashboard and alert definitions | Runtime/observability owner | `deploy/` provisioning, dashboard, and alert files | Update `docs/RUNBOOK.md` with smoke and triage steps |
| Runbook checks | Runtime/observability owner | `docs/RUNBOOK.md` | Keep commands aligned with Compose service names and ports |
| Incident response | Operator/on-call owner | O2 alert rules plus future failure drills | Use logs, traces, and SSE for per-job diagnosis; keep Prometheus labels low-cardinality |

TDD gate:

- [x] Add failing API/OpenAPI contract tests before changing handler behavior.
- [x] Use focused checks: `go test ./internal/api ./internal/store`.
- [x] Update `docs/openapi.yaml`, `docs/API_PLAN.md`, `docs/PHASE8.md`, and `docs/RUNBOOK.md` after tests pass.

Regression prompt for future O0 contract checks:

```text
Use the Standard TDD Preamble. Reconcile Wiremind observability contracts before adding new behavior. First add failing API/OpenAPI tests proving /health, /metrics, /api/v1/jobs, and /api/v1/jobs/{id}/stream match docs and response schemas. Define whether SSE emits raw Job snapshots or typed progress events, and ensure Prometheus metrics avoid job_id labels. Then make the smallest spec/docs/runtime changes needed. Run go test ./internal/api ./internal/store and update docs/openapi.yaml, docs/API_PLAN.md, docs/PHASE8.md, docs/RUNBOOK.md, and docs/OBSERVABILITY_ROADMAP.md.
```

## O1 - Runtime Health And Readiness

Goal: expose actionable liveness/readiness state for the API, database, Redis, workers, queue, and disk.

- [x] Add structured health fields under one public `/health` response.
- [x] Add Postgres ping latency and error details.
- [x] Add Redis ping latency and error details.
- [x] Add queue depth, in-flight count, retry count, dead-letter count, and oldest queued job age.
- [x] Add worker heartbeat count, stale worker detection, and worker metadata.
- [x] Add disk free-space check for input/output/temp locations.
- [x] Preserve public access for `/health`, `/metrics`, `/docs`, and `/openapi.yaml` after auth lands.

TDD gate:

- [x] Failing tests for DB down, Redis down, zero workers, stale worker TTL, low disk, and degraded/down aggregation.
- [x] Use focused checks: `go test ./internal/api ./internal/queue ./config`.

Regression prompt for future O1 health checks:

```text
Use the Standard TDD Preamble. Verify or extend Go/runtime health aggregation. First add failing internal/api and internal/queue tests proving /health still reports postgres, redis, queue_depth, in_flight_jobs, retry_count, dead_letter_count, oldest_queued_job_age_seconds, active_worker_count, stale_worker_count, workers, disk_free_bytes, component errors, and aggregate status up|degraded|down. Then make the smallest runtime or contract changes needed. Run go test ./internal/api ./internal/queue ./config and go test ./... when libpcap headers are available. Update docs/openapi.yaml, docs/RUNBOOK.md, docs/ARCHITECTURE.md, docs/PHASE8.md, docs/PHASE9.md, and docs/OBSERVABILITY_ROADMAP.md.
```

## O2 - Metrics, Dashboards, Alerts, And SLOs

Goal: give operators measurable service, job, parser, queue, dependency, and delivery signals.

- [x] Add job lifecycle counters for submitted, claimed, started, completed, and failed. Metric event names for retried and dead-lettered are reserved, but real increments remain deferred until durable retry/dead-letter semantics exist.
- [x] Add parser/enrichment metrics: packets, bytes, flows, protocol event counts, parse duration, enrich duration.
- [x] Add queue metrics: pending depth, in-flight count, retry count, dead-letter count, worker count, oldest job age. Since 2026-12-24 the API refreshes them every 15 seconds. Before that they changed only when someone called `/health`.
- [x] Add dependency metrics: DB latency, Redis latency, threat-intel latency, threat-intel error count, cache hit/miss.
- [x] Add SSE metrics: active streams, stream duration, emitted events, disconnects, errors.
- [ ] Add auth/rate metrics after auth exists: token requests, auth failures, RBAC denials, allowed/limited requests.
- [x] Add delivery metrics after delivery state exists: attempts, failures, latency, pending HITL, approvals, rejections.
- [x] Add Grafana provisioning for Prometheus and Loki datasources.
- [x] Add starter dashboards for API, jobs/workers, parser/enrichment, dependencies, AI agents, delivery, and logs.
- [x] Add Prometheus alert rules for API down, dependency degradation, no active workers, queue backlog age, dead-letter growth, SSE failures, high p95 latency, auth failure spikes, rate-limit spikes, provider budget exhaustion, and delivery failures. Auth/rate-limit and AI budget alerts use reserved metric names until those runtime exports exist.
- [x] Define initial SLOs: API availability, job completion success, queue latency, parse throughput, agent/report latency, and delivery completion in [OBSERVABILITY_SLOS.md](OBSERVABILITY_SLOS.md).
- [x] Keep the current service baseline explicit: `deploy/prometheus.yml`, `deploy/prometheus/rules/wiremind-alerts.yml`, and Grafana provisioning/dashboard files now exist in `deploy/`.

TDD gate:

- [x] Use `prometheus/testutil` for counter/gauge/histogram assertions before implementation.
- [x] Validate dashboard/provisioning/alert files with config tests before compose rollout.

Implemented O2 source files:

- `internal/observability/metrics.go`
- `internal/observability/metrics_test.go`
- `deploy/observability_config_test.go`
- `deploy/prometheus.yml`
- `deploy/prometheus/rules/wiremind-alerts.yml`
- `deploy/grafana/provisioning/datasources/datasources.yml`
- `deploy/grafana/provisioning/dashboards/dashboards.yml`
- `deploy/grafana/dashboards/*.json`
- `docs/OBSERVABILITY_SLOS.md`

Future prompts:

```text
Use the Standard TDD Preamble. Expand Prometheus metrics for Go runtime observability. First add failing prometheus/testutil coverage for job submitted/claimed/started/completed/failed/retried/dead-lettered counters, parse/enrich duration histograms, packet/flow/protocol counters, queue depth gauges, worker count gauges, dependency latency metrics, cache hit/miss metrics, and SSE stream metrics. Then implement scoped collectors without duplicate global registration failures in tests. Run go test ./internal/api ./internal/queue ./cmd/forensics ./internal/enrichment ./config and go test ./... when libpcap headers are available. Update deploy/prometheus.yml, docs/RUNBOOK.md, and docs/OBSERVABILITY_ROADMAP.md.
```

```text
Use the Standard TDD Preamble. Add Grafana provisioning, Prometheus alert rules, and SLO documentation. First add config/render or smoke tests proving datasource, dashboard, and alert files are valid. Then add dashboards for API, jobs/workers, parser/enrichment, dependencies, AI agents, delivery, and logs. Define SLOs for API availability, job success, queue latency, parse throughput, agent/report latency, and delivery completion. Run docker compose config plus Prometheus/Grafana smoke checks. Update docs/RUNBOOK.md, docs/PHASE8.md, docs/PHASE9.md, and docs/OBSERVABILITY_ROADMAP.md.
```

## O3 - Logs, Correlation, Audit, And Error Reporting

Goal: make logs and error events useful for incident response without leaking sensitive packet content.

- [x] Standardize container Go logs as JSON with a shared `slog` redaction handler.
- [x] Standardize Python logs through `structlog` redaction/context helpers with compatible correlation fields.
- [x] Add request IDs and trace IDs to API requests, response headers, job submission, queue payloads, and worker logs.
- [x] Include implemented O3 fields on API/worker paths: `request_id`, `trace_id`, `job_id`, `worker_id`, route, method, status, latency, stage, packet count, flow count, and error class.
- [x] Wire `run_id` through Python orchestrator, specialist agent, and finding logs through the O5 run/finding contract.
- [x] Redact full PCAP paths, payload content, secrets, API keys, and raw evidence where needed.
- [x] Fix Promtail config/compose so Loki receives actual Docker container stdout for `forensics`, `worker`, and `agents`.
- [x] Decide the Loki ingestion path: Docker/container stdout is canonical for Compose; mounted app log files remain optional local artifacts, not the Loki source.
- [ ] Add auth audit logs after auth exists: subject, auth type, role, method, endpoint, status, latency, correlation ID.
- [x] Add Sentry panic/recovery middleware for API panics.
- [x] Capture worker job failures with job context and stable fingerprints.
- [x] Attach AI agent context to Sentry events: `run_id`, `job_id`, `agent`, `trace_id`, provider, budget state, tool name, redacted evidence count.

TDD gate:

- [x] Log-capture tests prove required fields on success and failure paths.
- [x] Sentry tests use fake transport; no real Sentry calls in unit tests.

Implemented O3 source files:

- `internal/observability/logging.go`
- `internal/observability/sentry.go`
- `internal/api/middleware.go`
- `internal/api/server.go`
- `internal/queue/redis.go`
- `cmd/forensics/main.go`
- `python/src/wiremind/logger.py`
- `deploy/promtail.yml`
- `docker-compose.yaml`

Regression and follow-up prompts:

```text
Use the Standard TDD Preamble. Regress O3 structured logging and Loki/Promtail wiring. First add or update failing log-capture tests proving API requests and worker jobs still emit request_id, trace_id, job_id, worker_id, method, route, status, latency, stage, packet_count, flow_count, and error_class without full paths or secrets. Then make the smallest runtime/config changes needed. Run go test ./internal/api ./internal/observability ./deploy, docker compose config, and a Loki labels smoke check. Update docs/RUNBOOK.md, docs/PHASE8.md, and docs/OBSERVABILITY_ROADMAP.md.
```

```text
Use the Standard TDD Preamble. Extend API/worker Sentry observability. First add failing tests with a fake Sentry transport proving the new failure path is captured with request_id, trace_id, route or job_id, stage, error_class, and redacted sensitive values. Then implement the smallest capture/redaction change. Run go test ./internal/api ./internal/observability ./config and update docs/RUNBOOK.md and docs/OBSERVABILITY_ROADMAP.md.
```

## O4 - Distributed Tracing

Goal: trace a single investigation across API, Redis, worker, parser, enrichment, Postgres, Python agents, report generation, and delivery.

- [x] Add OpenTelemetry config: service name, endpoint, sampling, enabled flag.
- [x] Trace `POST /api/v1/jobs`.
- [x] Propagate trace/job context through queue payload or metadata.
- [x] Trace Redis publish/claim. Ack/fail spans remain blocked by future durable queue transitions.
- [x] Trace worker consume, parser, enrichment, output write, and Postgres persist.
- [x] Trace threat-intel lookups and mark external-provider errors.
- [x] Trace SSE subscription lifecycle.
- [x] Trace Python orchestrator, specialist agents, tool calls, RAG lookup, and report generation. Provider fallback spans remain blocked until provider fallback runtime exists.
- [ ] Trace n8n delivery handoff with workflow run ID when available.
- [x] Keep Jaeger compose ports and runbook smoke checks aligned.
- [x] Prove application spans with in-memory exporter tests before relying on Jaeger.
- [ ] Run a target-environment OTLP smoke proving exported spans appear in Jaeger after compose startup.

TDD gate:

- [x] Use an in-memory OpenTelemetry exporter to assert span names, attributes, parent/child linkage, and error status before OTLP rollout.

Implemented O4 source files:

- `config/config.go`
- `config/config_test.go`
- `internal/observability/tracing.go`
- `internal/observability/tracing_test.go`
- `internal/api/server.go`
- `internal/api/server_tracing_test.go`
- `internal/api/middleware.go`
- `internal/queue/redis.go`
- `internal/parser/pcap.go`
- `internal/enrichment/pipeline.go`
- `internal/enrichment/threatintel.go`
- `internal/output/writer.go`
- `cmd/forensics/main.go`
- `python/src/wiremind/tracing.py`
- `python/src/wiremind/client.py`
- `python/src/wiremind/agents/orchestrator.py`
- `python/src/wiremind/agents/specialists.py`
- `python/src/wiremind/agents/reporting.py`
- `python/src/wiremind/tools/base.py`
- `python/src/wiremind/tools/core.py`
- `python/src/wiremind/knowledge/vectorstore.py`
- `python/src/wiremind/main.py`
- `python/tests/test_client.py`
- `python/tests/test_tracing.py`
- `python/tests/test_orchestrator.py`
- `python/tests/test_specialists.py`
- `docker-compose.yaml`

Remaining O4 boundaries:

- Durable Redis ack/fail/retry/dead-letter spans require the future queue reliability work.
- Provider fallback spans require provider fallback runtime.
- n8n delivery handoff spans require a delivery workflow/run contract.

Future prompts:

```text
Use the Standard TDD Preamble. Regress OpenTelemetry tracing for the Go API and worker. First add tests with an in-memory exporter proving spans exist for submit_job, redis_publish, worker_consume, parse, enrich, postgres_persist, output_write, and job_complete, with job_id and error status attributes. Then verify configurable OTLP export to Jaeger. Run go test ./internal/api ./internal/queue ./cmd/forensics ./config when libpcap headers are available and a Jaeger/OTLP compose smoke in the target environment. Update docs/ARCHITECTURE.md, docs/RUNBOOK.md, and docs/OBSERVABILITY_ROADMAP.md.
```

```text
Use the Standard TDD Preamble. Add Python agent tracing without live LLM calls. First add failing pytest coverage with an in-memory exporter proving spans for orchestrator_run, specialist_agent, tool_call, rag_lookup, report_generation, provider_fallback, and agent_error with run_id, job_id, agent, finding_count, and error attributes. Then implement minimal trace hooks. Run cd python && python -m pytest tests/ -v and update docs/PHASE3.md, docs/ARCHITECTURE.md, and docs/OBSERVABILITY_ROADMAP.md.
```

## O5 - AI Observability And Quality

Goal: make AI findings explainable, measurable, and cost-visible before more LLM autonomy is added.

AI cost governance is detailed in [AI_COSTING.md](AI_COSTING.md). O5 owns the
observable signals; Phase 8B in [CODEX_PHASE_CHECKLISTS.md](CODEX_PHASE_CHECKLISTS.md)
owns the execution checklist.

- [x] Clean Python tests so specialist and E2E fixtures use nested Go API wrappers.
- [x] Add normalized finding/verdict envelope with `trace_id`, `run_id`, `agent`, `finding_id`, severity, raw confidence, optional calibrated confidence, evidence refs, MITRE refs, tool trace summary, and critique status.
- [x] Add deterministic agent trace recorder events: `reason`, `tool_call`, `observation`, `decision`, `finding_emitted`, `error`, `budget_exhausted`.
- [x] Add tool-call observability: allow/deny decisions, argument validation failures, latency, result size, API error class, and nested-shape warnings.
- [x] Add local finding-quality evals: precision/recall by finding type, severity correctness, evidence completeness, MITRE mapping correctness, duplicate finding rate, false-positive suppression impact.
- [x] Add RAG evals: recall@k, MRR, empty-store behavior, stale/irrelevant context rate.
- [x] Add cost/token telemetry: selected provider, model, purpose, prompt tokens, completion tokens, cached tokens, estimated cost, actual cost, pricing version, budget remaining, skipped-call metadata.
- [x] Add budget state events: `budget_available`, `reserved`, `reconciled`, `budget_exhausted`, `unknown_pricing`, and `incomplete_usage`.
- [x] Add cost metrics without high-cardinality labels: planned calls, executed calls, skipped calls, token usage, estimated spend, actual spend, and fallback spend delta by provider/model tier/agent class.
- [x] Add provider fallback visibility: fallback reason, retry count, terminal provider, quality/cost change.
- [x] Add confidence calibration metrics: raw versus calibrated confidence, Brier score, and expected calibration error.
- [x] Add AI Sentry context: run, job, agent, trace, provider, budget state, tool name, redacted evidence counts.

TDD gate:

- [x] Add failing pytest coverage before each behavior.
- [x] Use fake clients/providers; no live LLM, Sentry, ChromaDB cloud, or network calls.
- [x] Run `cd python && python -m pytest tests/ -v` before handoff unless blocked.

Implemented O5 source files:

- `python/src/wiremind/ai_observability.py`
- `python/src/wiremind/state.py`
- `python/src/wiremind/agents/specialists.py`
- `python/src/wiremind/agents/orchestrator.py`
- `python/src/wiremind/agents/correlation.py`
- `python/src/wiremind/agents/reporting.py`
- `python/src/wiremind/tools/base.py`
- `python/src/wiremind/logger.py`
- `python/src/wiremind/main.py`
- `python/tests/test_ai_observability.py`
- `python/tests/test_specialists.py`
- `python/tests/test_e2e.py`

Remaining O5 boundaries:

- O5 cost metrics are deterministic in-process records for tests and agent
  runtime metadata; source-controlled Prometheus/Grafana AI cost panels remain
  future O2/O6 integration work.
- Provider fallback visibility records fallback metadata, retry count, terminal
  provider, quality delta, and cost delta, but live multi-provider model calls
  are still future Phase 12 work.
- Finding, cost, and eval state is not exposed through the Go API or UI yet, so
  `docs/openapi.yaml` is unchanged.
- Full Python pytest passes with temporary test dependencies installed under
  `/tmp/wiremind-o5-deps`.

Future prompts:

```text
Use the Standard TDD Preamble. Add AI observability contract coverage. First update or add failing pytest coverage proving every finding carries trace_id, run_id, finding_id, raw_confidence, optional calibrated_confidence, evidence refs, MITRE refs, tool_trace summary, and critique status while preserving nested Go API fixtures. Then implement the minimal Pydantic contract and adapt specialists, correlation, and reporting. Run targeted Python tests, then python -m pytest tests/ -v. Update docs/ARCHITECTURE.md, docs/PHASE3.md, and docs/OBSERVABILITY_ROADMAP.md only after tests pass.
```

```text
Use the Standard TDD Preamble. Add a deterministic Python agent trace recorder. First add failing tests proving reason, tool_call, observation, decision, finding_emitted, error, and budget_exhausted events are recorded with monotonic sequence numbers and redacted payload summaries. Use fake specialists/tools. Then wire the recorder through orchestrator and specialist runs without live LLM calls. Update docs/PHASE8.md, docs/RUNBOOK.md, and docs/OBSERVABILITY_ROADMAP.md.
```

```text
Use the Standard TDD Preamble. Add AI cost telemetry without live provider calls. First add failing pytest coverage proving provider, model, purpose, prompt tokens, completion tokens, cached tokens, estimated cost, actual cost, pricing_version, budget_limit, budget_remaining, skipped_call_reason, and fallback_reason are recorded without raw prompt text, raw packet payloads, secrets, or full PCAP paths. Add metrics tests only with fake collectors or prometheus/testutil, and keep Prometheus labels low-cardinality. Then implement the smallest telemetry plumbing through the Python agent runtime and trace recorder. Run cd python && python -m pytest tests/test_cost_controls.py tests/test_orchestrator.py -v and cd python && python -m pytest tests/ -v. Update docs/AI_COSTING.md, docs/OBSERVABILITY_ROADMAP.md, docs/RUNBOOK.md, and docs/ARCHITECTURE.md only after tests pass.
```

```text
Use the Standard TDD Preamble. Add local AI quality, RAG, cost, provider, and confidence observability. First add failing pytest cases for MITRE/playbook evals, recall@k, MRR, token/cost accounting, provider fallback reason, raw-vs-calibrated confidence preservation, Brier score, and expected calibration error. Use fake providers only. Then implement deterministic helpers and metadata. Update docs/AI_ROADMAP.md, docs/PHASE3.md, docs/PHASE9.md, and docs/OBSERVABILITY_ROADMAP.md.
```

## O6 - Profiling And Resource Visibility

Goal: make CPU, memory, parse cost, worker cost, and Python agent cost visible without exposing unsafe profiling in production.

- [x] Add configurable Go pprof endpoint, disabled by default or localhost/admin-gated.
- [x] Add pprof route tests proving disabled-by-default behavior and access gates.
- [x] Add Pyroscope service/config after pprof basics are testable.
- [x] Profile `forensics serve` and `forensics worker` separately with gated pprof paths. Python agent continuous profiling remains future profiling-agent selection work.
- [x] Add container CPU/memory dashboard panels through cAdvisor and the Wiremind Resource Visibility dashboard.
- [ ] Add LLM token budget and spend panels after O5 Python cost telemetry is exported to Prometheus.
- [x] Document safe profiling in Docker and production-like runs.

TDD gate:

- [x] Config tests for profiling enabled/disabled behavior.
- [x] Route tests for pprof gate.
- [x] Compose/config validation for Pyroscope and cAdvisor service provisioning.

Implemented O6 source files:

- `config/config.go`
- `config/config.yaml`
- `config/config_test.go`
- `internal/api/pprof.go`
- `internal/api/server.go`
- `internal/api/server_test.go`
- `cmd/forensics/profiling.go`
- `cmd/forensics/profiling_test.go`
- `cmd/forensics/main.go`
- `docker-compose.yaml`
- `deploy/prometheus.yml`
- `deploy/observability_config_test.go`
- `deploy/grafana/provisioning/datasources/datasources.yml`
- `deploy/grafana/dashboards/wiremind-resource-visibility.json`

Remaining O6 boundaries:

- Pyroscope is provisioned as the profiling backend, but continuous profile
  ingestion still needs a future Go/Python agent integration.
- Python agent profiling remains manual until the project selects a Python
  profiling approach.
- O5 token/spend records are still in-process Python telemetry, so LLM
  budget/spend Grafana panels remain blocked on Prometheus export.

Regression prompt:

```text
Use the Standard TDD Preamble. Regress O6 profiling gates and resource
visibility. First add or update failing config, httptest, and deploy config
coverage proving pprof is disabled by default, enabled only by explicit config,
protected by loopback or X-Profiling-Token, worker profiling uses a separate
listener, Prometheus scrapes cAdvisor, and Grafana provisions Pyroscope plus the
resource dashboard. Then make the smallest runtime/config changes needed. Run
go test ./config ./internal/api ./cmd/forensics ./deploy and docker compose
config. Update docs/RUNBOOK.md, docs/PHASE8.md, docs/PHASE9.md, and
docs/OBSERVABILITY_ROADMAP.md.
```

## O7 - Delivery And Workflow Observability

Goal: make n8n, HITL, and report delivery measurable and diagnosable.

- [x] Define delivery state separately from parse job state.
- [x] Resolve the planned `analyst_rejected` mismatch: `PHASE9.md` now keeps parse `Job.status` limited to `pending`, `processing`, `completed`, and `failed`; analyst rejection is `DeliveryState.status=rejected`.
- [x] Track delivery attempts for Slack, email, Jira, S3, and Confluence.
- [x] Store delivery status, retry count, last error, artifact paths, and workflow run ID.
- [x] Add n8n workflow run IDs to logs and audit records.
- [x] Add metrics for delivery attempts, failures, latency, pending HITL, approvals, and rejections.
- [x] Provide dry-run workflow tests before real credentials.
- [x] Add runbook failure drills for missing artifacts, rejected HITL, failed job, and connector failure.

TDD gate:

- [x] API/store tests for delivery state and HITL recording.
- [x] Mocked workflow smoke for approve, reject, failed job, missing artifact, dry-run, and retry paths.

Implemented O7 source files:

- `internal/models/delivery.go`
- `internal/store/postgres.go`
- `internal/store/postgres_test.go`
- `internal/api/server.go`
- `internal/api/server_test.go`
- `internal/observability/metrics.go`
- `internal/observability/metrics_test.go`
- `deploy/observability_config_test.go`
- `deploy/grafana/dashboards/wiremind-delivery.json`
- `docs/openapi.yaml`

Remaining O7 boundaries:

- The backend contract and dry-run API tests exist; source-controlled n8n workflow JSON and real Slack/email/Jira/S3/Confluence connector credentials remain Phase 9C delivery automation work.
- O4 delivery handoff spans still need runtime n8n workflow execution to emit or forward trace context.

Future prompt:

```text
Use the Standard TDD Preamble. Regress or extend the O7 delivery/HITL observability contract n8n uses. Start with failing API/store/metrics tests for delivery attempts, artifact paths, approval/rejection state, workflow run IDs, retry counts, last error classes, dry-run/retry paths, and low-cardinality delivery metrics. Preserve the resolved analyst_rejected mismatch: rejection belongs in DeliveryState.status, not Job.status. Then implement the smallest contract support. Run go test ./internal/api ./internal/store ./internal/observability ./deploy and update docs/openapi.yaml, docs/PHASE9.md, docs/API_PLAN.md, docs/RUNBOOK.md, and docs/OBSERVABILITY_ROADMAP.md.
```

## O8 - Smoke, Operations, And Failure Drills

Goal: give operators exact checks for every observability layer.

- [x] Add runbook smoke commands for health, metrics, Prometheus targets, Grafana datasource, Jaeger traces, Loki labels/log queries, Sentry test capture, and Pyroscope.
- [x] Add failure drills: DB down, Redis down, no workers, queue backlog, dead-letter growth, SSE disconnects, auth failure spike, rate-limit spike, delivery failure, provider budget exhaustion.
- [x] Add docs-only placeholders for live Sentry test capture and provider budget exhaustion drills now; replace them with executable commands only after target-environment Sentry credentials and cost-telemetry runtime support exist. API/worker Sentry unit tests already use fake transports. Cost drill details stay aligned with [AI_COSTING.md](AI_COSTING.md#phase-c3---cost-observability) and [AI_COSTING.md](AI_COSTING.md#phase-c6---operations-and-governance).
- [x] Add expected dashboard panels and alert names.
- [x] Keep commands compatible with local Docker Compose.
- [x] Document known local test blockers, including missing `pcap.h` when libpcap headers are absent.

TDD/smoke gate:

- [x] Docs-only additions are allowed without code tests.
- [x] Alert-rule config changes are covered by deploy config assertions.
- [x] Scripts or smoke automation must fail first against a missing condition before implementation.

Implemented O8 files:

- `deploy/prometheus/rules/wiremind-alerts.yml`
- `deploy/observability_config_test.go`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_AGENTS.md`
- `CHANGELOG.md`

O8 keeps auth/rate-limit, live Sentry, provider budget-exhaustion, continuous
profile ingestion, and real connector delivery execution as documented
placeholders until their runtime features and credentials exist. Local
executable validation remains `docker compose config` plus the runbook smoke
commands.

Future prompt:

```text
This is a docs and smoke-focused observability task. Do not change production code unless a failing smoke check requires it. Define Prometheus alert rules and runbook diagnosis commands for API error rate, queue backlog age, no active workers, dead-letter growth, SSE failures, auth failure spikes, rate-limit spikes, provider budget exhaustion, and delivery failures. Add Grafana panel expectations and exact curl/docker commands. Run docker compose config and document any blocked smoke checks.
```
