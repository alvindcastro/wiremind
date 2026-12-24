# Phase 8 — Productionization, Observability & Refinement

## Goal
Transform the `wiremind` forensics engine into a reliable, high-performance, and observable system ready for real-world deployment.

The baseline observability services are tracked here. The detailed hardening
roadmap, TDD gates, and future prompts live in
[OBSERVABILITY_ROADMAP.md](OBSERVABILITY_ROADMAP.md).

---

## Checklist

### 🏗️ Infrastructure & Scalability
- [x] **Step 1: HTTP API Server** — REST endpoints for tool access.
- [x] **Step 2: PostgreSQL Store** — GORM-backed persistence for findings.
- [x] **Step 3: Redis Job Queue** — Asynchronous PCAP processing.
- [x] **Step 4: Docker Compose** — One-command startup for all services.
- [ ] **Step 5: JWT Authentication** — Secure the Go HTTP API.
- [ ] **Step 6: Worker Scaling** — Horizontal scaling of forensics workers via Redis.
- [x] **Step 18: Standalone ChromaDB** — Persistent vector storage for AI agents. ✓
- [x] **Step 21: Loki/Promtail service baseline** — Compose includes Loki and Promtail; O3 selects Docker stdout ingestion for `forensics`, `worker`, and `agents` through Promtail Docker service discovery.
- [ ] **Step 22: Secret Management (Vault)** — Securely manage API keys and database credentials.
- [ ] **Step 19: Workflow Automation (n8n)** — Post-analysis orchestration and alerting.

### 👁️ Observability & Monitoring
- [x] **Step 7: Basic Health Checks** — `/health` endpoint checking API status and PostgreSQL state when enabled.
- [x] **Step 8: Logging library baseline** — Go containers now use JSON `slog` with shared redaction, API/worker correlation fields, and Python `structlog` redaction/context helpers; O5 adds Python agent `run_id`, finding, provider/model, budget, and tool context fields.
- [x] **Step 9: Prometheus Metrics** — `/metrics` endpoint for low-cardinality API, job, queue, parser, enrichment, dependency, threat-intel cache, and SSE metrics. The worker has its own page, and Prometheus reads both.
- [x] **Step 10: Jaeger and OpenTelemetry tracing** — Compose exposes Jaeger/OTLP ports; O4 now exports application spans across Go API/queue/worker and Python agents. Delivery handoff spans remain future n8n workflow-runtime work.
- [x] **Step 11: OpenAPI/Swagger Specification** — Defined `docs/openapi.yaml` for all API endpoints. ✓
- [x] **Step 24: SSE Progress Streaming** — Real-time status updates for long-running jobs. ✓
- [x] **Step 12: Sentry SDK/config baseline** — SDK/config wiring exists; O3 adds fake-transport-tested API panic capture, worker failure capture, stable fingerprints, and redaction. O5 adds AI Sentry context helpers for run, job, agent, trace, provider, budget state, tool name, and redacted evidence counts.
- [x] **Step 20: Grafana service baseline** — Compose includes Grafana with O2 source-controlled datasource and dashboard provisioning.
- [x] **Step 23: Profiling service baseline** — gated Go pprof endpoints, a Pyroscope service/datasource baseline, and cAdvisor-backed CPU/memory panels are in place. Continuous Go/Python profile ingestion remains future work.

### Observability Hardening Track
- [x] **O0: Contract and baseline reconciliation** — aligned `/health`, `/metrics`, jobs, SSE, OpenAPI, and runbook behavior.
- [x] **O1: Runtime health and readiness** — added Redis, queue, worker heartbeat, disk, and degraded/down-state details.
- [x] **O2: Metrics, dashboards, alerts, and SLOs** — added Go runtime metrics, Prometheus alert rules, Grafana provisioning/dashboards, and initial SLO docs. O7 adds delivery metrics; auth/rate and AI runtime metrics remain future feature-specific work.
- [ ] **O3: Logs, correlation, audit, and Sentry** — core API/worker logging, correlation, Docker stdout Loki ingestion config, redaction, and Sentry capture are implemented; auth audit and AI agent/run context remain feature-dependent follow-up work.
- [x] **O4: Distributed tracing** — trace API → queue → worker → parser/enrichment → persistence → Python agents. Delivery handoff spans now require runtime n8n workflow execution to emit or forward trace context.
- [x] **O5: AI observability and quality** — added normalized finding envelopes, deterministic agent traces, tool-call telemetry, local eval metrics, token/cost telemetry scaffolding, fallback metadata, confidence calibration metrics, and AI Sentry context helpers; cost policy is detailed in [AI_COSTING.md](AI_COSTING.md).
- [x] **O6: Profiling and resource visibility** — gated pprof, worker profiling listener, cAdvisor CPU/memory metrics, Pyroscope baseline, resource dashboard, and safe profiling docs are in place. Python profiling agent selection and Prometheus-exported LLM spend panels remain future work.
- [x] **O7: Delivery observability** — backend contract tracks n8n workflow runs, HITL decisions, delivery attempts, artifacts, failures, and delivery dashboard metrics. Source-controlled n8n workflows and real connector credentials remain Phase 9C work.
- [x] **O8: Smoke and operations** — added exact Docker Compose smoke checks, dashboard/panel expectations, alert names, failure drills, and documented placeholders for auth/rate-limit, live Sentry, and provider budget-exhaustion runtime gaps.

### 🛠️ Refinement & AI Integration
- [x] **Step 13: Entity Resolution** — Initial schema and correlation models for host/user tracking.
- [x] **Step 25: Advanced Search & Filtering** — Implemented query parameters for IPs, protocols, and aggregate threat view. ✓
- [ ] **Step 14: Persistent Cache** — Redis-backed cache for GeoIP and Threat Intel lookups.
- [ ] **Step 15: API Rate Limiting** — Intelligent handling of VirusTotal/AbuseIPDB quotas.
- [ ] **Step 16: Resource Limits** — Docker CPU/Memory limits and LLM token spend caps; see [AI_COSTING.md](AI_COSTING.md) for provider-neutral budget phases.
- [ ] **Step 17: Automated Pruning** — Purge old PCAPs and findings from Postgres/Redis.

---

## Detail: Observability & Refinement Brainstorm

### Health & Liveness
- **Endpoint**: `GET /health`
- **O0 baseline**: returns aggregate `status` and `postgres` (`up`, `down`, or `not_initialized`) when Postgres is enabled.
- **O1 current contract**: returns aggregate `status` (`up`, `degraded`, or `down`), `checked_at`, Postgres and Redis status/latency/error fields, queue depth, in-flight/retry/dead-letter counts, oldest queued job age, active/stale worker counts with worker metadata, disk free bytes, disk checks for input/output/temp locations, and component error reasons.
- **Remaining health boundary**: retry and dead-letter counts are exposed from reserved Redis keys, but durable ack/retry/dead-letter queue semantics remain future worker reliability work.

### Metrics, Dashboards, Alerts, And SLOs
- **Runtime metrics**: O2 records API request count/duration; job submitted, claimed, started, completed, and failed events; parser packets, bytes, flows, protocol packet/event counts, and duration; enrichment record counts and duration; queue depth, in-flight, retry, dead-letter, oldest job age, active workers, and stale workers; dependency latency/errors; threat-intel cache hit/miss; and SSE stream activity, duration, events, disconnects, and errors.
- **Provisioning**: Prometheus loads `deploy/prometheus/rules/wiremind-alerts.yml`; Grafana loads Prometheus/Loki datasources and dashboards from `deploy/grafana/`.
- **SLOs**: Initial API availability, job completion success, queue latency, parse throughput, agent/report latency, and delivery completion targets live in [OBSERVABILITY_SLOS.md](OBSERVABILITY_SLOS.md).
- **Remaining O2 boundaries**: retry/dead-letter transition counters need durable queue semantics; auth/rate metrics need Phase 9A auth and rate limiting; AI runtime panels need future Prometheus/Grafana wiring for the O5 Python cost/eval records.

### Logs, Correlation, Loki, And Sentry
- **Go log format**: `forensics`, `worker`, and CLI paths use JSON `slog` with redaction for full PCAP paths, API keys, tokens, passwords, secrets, payloads, and raw evidence fields.
- **Correlation**: API middleware emits `X-Request-ID` and `X-Trace-ID`, logs request method/route/status/latency, and propagates IDs into Redis queue payloads. Workers include those IDs plus `job_id`, `worker_id`, stage, packet/flow counts, and error class.
- **Loki path**: Promtail uses Docker stdout discovery via `/var/run/docker.sock` and keeps `forensics`, `worker`, and `agents` logs. Mounted `./logs` files are not the canonical Loki source.
- **Sentry**: API panics and worker job failures are captured with stable fingerprints and redacted context using fake-transport-tested helpers.
- **Remaining O3 boundaries**: auth audit logs require Phase 9A auth; O5 provides Python orchestrator/specialist `run_id` fields and AI Sentry context helpers, but live Sentry delivery still requires deployment config.

### Distributed Tracing (OpenTelemetry)
Trace the lifecycle of a `job_id`:
1. `POST /api/v1/jobs` (API Server)
2. `LPUSH wiremind:jobs` (Redis)
3. `BRPop` (Worker)
4. `internal/parser.Parse()`
5. `internal/enrichment.Enrich()`
6. Python API client calls, orchestrator run, specialist agents, tools, RAG lookup, and report generation

Implemented boundaries:

- Go tracing is configured through `tracing` config or `OTEL_*` env vars.
- Queue payloads carry optional W3C `traceparent` and `tracestate` metadata.
- Compose exports Go and Python traces to Jaeger at `http://jaeger:4318/v1/traces`.

Remaining boundaries:

- Redis ack/fail/retry/dead-letter spans require future durable queue semantics.
- Provider fallback spans require future model-provider fallback runtime.
- n8n workflow handoff spans require runtime n8n workflows to emit or forward trace context now that the O7 backend delivery contract exists.

### Profiling And Resource Visibility
- **Go pprof**: disabled by default through the `profiling` config block. When enabled, API pprof routes live under `/debug/pprof/*` and allow loopback requests or requests with `X-Profiling-Token`.
- **Worker profiling**: `forensics worker` starts a separate pprof listener at `profiling.listen_addr` so worker profiles can be collected independently from the API server.
- **Resource metrics**: Compose includes cAdvisor and Prometheus scrapes it for container CPU and memory metrics. Grafana provisions the Wiremind Resource Visibility dashboard with container CPU/memory, parser p95 duration, enrichment p95 duration, and worker lifecycle panels.
- **Pyroscope**: Compose includes a Pyroscope service and Grafana datasource as the O6 backend baseline. Continuous profile ingestion for Go and Python remains future work.
- **AI spend panels**: O5 cost records are still in-process Python telemetry, so LLM token/spend Grafana panels remain deferred until Prometheus export exists.

### Smoke, Operations, And Failure Drills
- **Smoke commands**: O8 expands [RUNBOOK.md](RUNBOOK.md#observability-smoke-commands) with exact local checks for `/health`, `/metrics`, Prometheus targets/rules/alerts, Grafana datasources and dashboards, cAdvisor, Loki labels and queries, Jaeger services, Sentry live-capture placeholders, Pyroscope, O7 delivery dry runs, Compose config, and O5 Python observability tests.
- **Dashboard and alert expectations**: O8 documents the provisioned Wiremind dashboard panel names and the current Prometheus alert names operators should see in local Compose.
- **Failure drills**: O8 documents drills for DB down, Redis down, no workers, queue backlog, dead-letter growth, SSE disconnects/errors, delivery failure, provider budget exhaustion, auth failure spikes, and rate-limit spikes.
- **Known boundaries**: Auth/rate-limit drills remain placeholders until Phase 9A exists; live Sentry capture requires target credentials; provider budget exhaustion requires future provider runtime config and Prometheus-exported cost metrics; `go test ./...` can be blocked locally by missing `pcap.h`.

### AI Observability And Quality
- **Finding envelope**: specialists normalize findings with `trace_id`,
  `run_id`, `job_id`, `agent`, `finding_id`, severity, raw confidence,
  optional calibrated confidence, evidence refs, MITRE refs, tool trace summary,
  and critique status.
- **Agent trace**: Python records deterministic `reason`, `tool_call`,
  `observation`, `decision`, `finding_emitted`, `error`, and
  `budget_exhausted` events with redacted payload summaries.
- **Quality and cost**: local evaluators cover finding precision/recall, evidence
  completeness, MITRE correctness, duplicate rate, false-positive suppression
  impact, RAG recall@k/MRR, Brier score, ECE, token/cost records, budget state
  events, and fallback metadata.
- **Remaining O5 boundaries**: live provider calls, env-backed pricing catalogs,
  durable API/UI run history, report cost sections, and Prometheus/Grafana AI
  cost panels remain future work.

### Refined Caching
Current Threat Intel cache is in-memory.
- **Refinement**: Move to Redis with a 24h TTL.
- **Benefit**: Restarts don't burn expensive API quotas.
- **Keyspace**: `threatintel:{ip_or_domain}`

### Progress Streaming (SSE)
The O0 baseline streams raw `Job` JSON snapshots as data-only Server-Sent Events:
`data: {"id":"...","status":"processing",...}`. The current snapshot is emitted
immediately on connect, then refreshed on the polling interval. Typed events
such as `queued`, `claimed`, `parsing`, `enriching`, `writing`, `persisted`,
`completed`, and `failed`, plus percent-complete fields, remain future O2
progress telemetry work.

### Entity Resolution
Correlating fragmented observations into unified entities.
- **Entities**: `Host`, `User`, `ExternalTarget`, `Campaign`.
- **Logic**: Use MAC, IP, and Hostname history to track a single machine across DHCP changes.
- **AI Help**: Specialists provide entity labels; Orchestrator merges them in Postgres.

---

## Summary of Completed Steps
1. **HTTP API Server** (Step 8 in PHASE2.md)
2. **PostgreSQL Store** (Step 9 in PHASE2.md)
3. **Redis Job Queue** (Step 10 in PHASE2.md)
4. **Docker Compose Orchestration** (Step 4)
5. **Advanced Health Checks** (Step 7)
6. **Logging library baseline (slog/structlog)** (Step 8)
7. **Prometheus Metrics** (Step 9)
8. **Sentry SDK/config baseline** (Step 12)
9. **Entity Resolution Schema** (Step 13)
10. **Loki/Promtail service baseline** (Step 21)
11. **Grafana service baseline** (Step 20)
12. **Jaeger service baseline** (Step 10)
13. **Standalone ChromaDB** (Step 18)
14. **Advanced Search & Filtering** (Step 25)
15. **SSE Progress Streaming** (Step 24)
16. **O1 Runtime Health and Readiness** (Postgres, Redis, queue, worker heartbeat, disk, aggregate status)
17. **O2 Metrics, Dashboards, Alerts, and SLOs** (runtime metrics, Prometheus rules, Grafana provisioning, SLO docs)
18. **O3 Core Logging and Error Reporting** (JSON logs, API/worker correlation, Docker stdout Promtail config, redaction, API panic and worker failure Sentry capture)
19. **O4 Distributed Tracing** (OpenTelemetry config, W3C queue propagation, Go API/worker spans, Python agent/RAG/report spans, Jaeger OTLP export)
20. **O5 AI Observability And Quality** (normalized finding envelope, deterministic agent trace recorder, tool-call telemetry, local quality/RAG/cost/calibration evaluators, fallback metadata, and AI Sentry context helpers)
21. **O6 Profiling And Resource Visibility** (gated Go pprof, worker profiling listener, cAdvisor metrics, Pyroscope baseline, and resource dashboard)
22. **O8 Smoke, Operations, And Failure Drills** (local smoke commands, dashboard/panel expectations, alert names, failure drills, and known local blockers)
