# Architecture — wiremind

How the codebase is structured and how data flows through it.

> For a higher-level overview and quick start, see [README.md](../README.md).
> For running the stack end-to-end, see [RUNBOOK.md](RUNBOOK.md).

---

## What it does

Takes raw network traffic (a `.pcap` file, a live interface, a pipe, etc.) and produces:

1. **Structured events** — per-protocol slices (DNS, TLS, HTTP, ICMP, Flows) parsed from raw packets.
2. **Enriched findings** — GeoIP, IOC matching, Shannon entropy, beacon detection, and optional threat intel (VirusTotal/AbuseIPDB) applied per flow.
3. **Persistent audit trail** — all findings written to PostgreSQL via GORM and queryable through a REST API.
4. **AI-agent insights** — five LangGraph specialist agents (DNS, TLS, HTTP, Lateral Movement, Beaconing) reason over the enriched data and emit structured findings with severity, confidence, and MITRE context.

---

## Data flow

[DIAGRAMS.md](DIAGRAMS.md) has the drawings: containers, packages, a capture's path to
evidence, queued jobs, the agents, masking, request checks, the database, and monitoring.

In short, `forensics parse` or a worker reads a capture, parses it into flows and protocol
events, enriches them, and saves them to PostgreSQL. The API serves that evidence to the
agents, the web UI, and the MCP server. Jobs submitted through the API or with
`parse --async` wait in Redis until a worker takes them. They may use only the allowed folders
(`internal/queue/folders.go`). The API checks the paths, and so does the worker, because a
job can be put in Redis without the API.

---

## Package map (Go Core)

### `internal/models`
Pure data — structs only, no logic. Evidence, jobs, delivery state, and agent findings (`finding.go`).
Every other package depends on this; nothing here depends on anything else. Includes GORM models and JSON tags for API/DB serialization.

### `internal/input`
Source adapters. Each one implements `PacketSource`.
- `pcap_file.go` / `pcapng.go`: **Pure-Go** `pcapgo` for offline analysis (no `libpcap` required).
- `live.go`: Live capture (requires `libpcap`/`Npcap`).
- `pipe.go`: stdin/named pipes support.

### `internal/parser`
Stateless (mostly) functions that turn packets into typed events.
- `pcap.go`: Main dispatch loop.
- `flow.go`: Bidirectional 5-tuple tracking plus health counters for retransmissions, RSTs, zero-window events, and duplicate ACKs.
- `dns.go`, `tls.go`, `http.go`, `icmp.go`: Protocol extractors. Every event carries its capture time. DNS response codes use the short names, such as `NXDOMAIN`.

A flow covers both directions. Its two ends are stored in sorted order, so `src_ip` is not necessarily the side that connected, and `dst_port` is not necessarily the service port.

### `internal/enrichment`
Multi-source enrichment pipeline.
- `geoip.go`: MaxMind GeoLite2 integration.
- `ioc.go`: Local blocklist matcher (IP, Domain, Hash).
- `entropy.go`: Shannon entropy for payload randomness.
- `beacon.go`: Jitter analysis for C2 detection.
- `threatintel.go`: Async VirusTotal and AbuseIPDB integration with in-memory caching.
- `pipeline.go`: Orchestrator for all enrichers.

### `internal/api`
Listens on `127.0.0.1` by default. The Docker image listens on all container interfaces, and Compose publishes the port to the local machine only.

`corsMiddleware` answers `403` to browser requests from any site not in `cors.allowed_origins`, and to requests whose `Host` is a public name, which stops DNS rebinding. Requests without an `Origin`, such as `curl` and the Python agents, are not affected.

`masked.go` serves `/api/v1/masked/`: jobs, overview, flows, events, hosts, and findings with every address and name replaced by a token. Filters accept tokens only, and compare them after masking, so no token is ever turned back into its value. Pages use a cursor over the row ID. `store.Scan*` reads a job in batches of 500, so each request costs time in proportion to the size of the job but not memory.

Go HTTP server (`internal/api/server.go`) providing REST endpoints (`/api/v1/flows`, `/dns`, `/stats`, etc.) to serve enriched results to Python agents.

The public `GET /health` route returns the O1 runtime readiness payload: aggregate `up|degraded|down` status, `checked_at`, Postgres and Redis status/latency/error fields, queue depth, in-flight/retry/dead-letter counts, oldest queued job age, active/stale worker counts, worker metadata, disk free-space checks, and component error reasons. `/health`, `/metrics`, `/docs`, and `/openapi.yaml` remain public operational routes.

The public `GET /metrics` route exposes O2 Prometheus metrics through scoped collectors: API request count/duration; job lifecycle events; parser packet/byte/flow/protocol counters and duration; enrichment record counters and duration; queue depth/in-flight/retry/dead-letter/worker gauges; dependency latency/error metrics; threat-intel cache hit/miss counters; and SSE stream metrics. Metric labels intentionally avoid `job_id`, raw IPs, domains, paths, and other high-cardinality evidence.

Each process counts its own work, so `forensics worker` serves a `/metrics` page too, on `worker_metrics_addr`. That is where the parser, enrichment, threat intel, and finished-job numbers of queued captures are. The page leaves out `wiremind_queue_*` and `wiremind_delivery_*`, because only the API keeps those and a worker would report zero.

The queue, dependency, and pending-delivery numbers describe a state rather than count events, so the API checks them every 15 seconds (`Server.refreshMetrics`). It doesn't do this while answering `/metrics`, because a slow database would then make the API look down to Prometheus.

O3 middleware wraps API routes with request correlation, access logging, and panic recovery. API responses include `X-Request-ID` and `X-Trace-ID`; `POST /api/v1/jobs` propagates those IDs into Redis queue payloads so worker logs and Sentry events can be joined back to the submitting request. Access logs are JSON `slog` records with route, method, status, latency, stage, and redacted fields.

O4 OpenTelemetry tracing is configurable through the `tracing` config block or
`OTEL_*` environment variables. The API extracts W3C `traceparent`/`tracestate`
headers while preserving the existing `X-Request-ID`/`X-Trace-ID` correlation
contract, and emits spans for job submission, Redis publish, and SSE
subscription lifecycle.

O6 profiling is configurable through the `profiling` config block or
`PROFILING_*` environment variables. Go pprof is disabled by default; when
enabled, `forensics serve` exposes `/debug/pprof/*` on the API server with
loopback or `X-Profiling-Token` gating, while `forensics worker` runs a separate
loopback profiling listener so API and worker profiles stay distinct.

O7 delivery observability adds a separate delivery/HITL contract under
`/api/v1/jobs/{id}/delivery` and `/api/v1/jobs/{id}/delivery/attempts`.
Delivery state records n8n workflow run ID, status, retry count, last error
class, and artifact paths without mutating parse `Job.status`; analyst
rejection is `DeliveryState.status=rejected`, not `analyst_rejected` on the job.

Also hosts two documentation endpoints:
- `GET /openapi.yaml` — serves the OpenAPI 3.0.3 spec embedded from `docs/openapi.yaml`
- `GET /docs` — Swagger UI (interactive browser, Swagger UI v5 via CDN)

### `docs`
Documentation package. Contains `openapi.yaml` (the OpenAPI 3.0.3 spec, source of truth for all API contracts) and `embed.go` (Go embed directive that bundles the YAML into the compiled binary so `/openapi.yaml` is served without filesystem access).

Code generation: run `oapi-codegen -config oapi-codegen.yaml docs/openapi.yaml` to produce typed Go structs and a `net/http` `StrictServer` interface in `internal/api/generated.go`.

### `internal/store`
PostgreSQL persistence layer using GORM. Handles automatic migrations and transaction-safe storage of all forensics findings.

Every evidence record belongs to a job. A flow ID is built from the 5-tuple, so two captures can share one; `job_id` and `flow_id` together identify a flow. Evidence stored before job scoping has an empty `job_id`.

`threats.go` selects flows tied to a known-bad IP or domain, or flagged as beacons, and lists the reasons. Entropy is reported but is not a threat by itself.

Text taken from packets can contain NUL or invalid UTF-8, which Postgres rejects. The store replaces those bytes with U+FFFD, so one packet cannot roll back a job.

Agent results are stored as analysis runs, one row per job and run ID. `latest: null` from `GET /api/v1/jobs/{id}/findings` means nobody analyzed the job; an empty findings list means the agents found nothing.

### `internal/apikey`
The format of API keys and the five permissions: `masked`, `read`, `write`, `admin`, and `unmask`. None includes another. `internal/store/apikeys.go` keeps the hashes, and `internal/api/auth.go` checks each request. `Server.apiRoutes` lists every endpoint with its permission, and a route without one stops the program at startup. A test compares the list with `x-permission` in `openapi.yaml`. See [RUNBOOK.md](RUNBOOK.md#api-keys).

### `internal/masking`
Turns evidence into records that may be sent to a cloud model. A `Masker` belongs to one job and replaces packet text with keyed tokens; the types in `views.go` list everything that may leave. The key is shared by all users of a database (`store.MaskingKey`). The `/api/v1/masked/` endpoints use it, and `store.LookUpTokens` reverses it for the `unmask` command and for `POST /api/v1/jobs/{id}/unmask`, which always needs a key with `unmask`. See [MASKING.md](MASKING.md).

### `internal/mcpserver`
Seven read-only MCP tools, built with the official Go SDK. Each one reads one `/api/v1/masked/` endpoint over HTTP and passes the JSON on as text. It imports neither the store nor the masking package, so it never holds raw evidence or the key. See [MCP_SERVER.md](MCP_SERVER.md).

### `internal/queue`
Redis-based job queue (`internal/queue/redis.go`) for asynchronous processing of PCAP files between the CLI and worker.
O1 health helpers expose Redis ping latency, pending queue depth from `wiremind:jobs`, reserved in-flight/retry/dead-letter counts from `wiremind:jobs:inflight`, `wiremind:jobs:retry`, and `wiremind:jobs:dead`, oldest queued job age, and worker heartbeat snapshots from `wiremind:workers:*`.

Queue publish/consume paths emit O2 job lifecycle metrics for submitted and claimed jobs. Durable ack/retry/dead-letter state transitions are still future worker reliability work; current retry/dead-letter queue metrics are gauges sourced from the reserved Redis keys.

O3 queue payloads include optional `request_id` and `trace_id` fields. They are internal correlation metadata, not public API response fields, and are used by workers for structured logs and error reporting.

O4 queue payloads also include optional W3C `traceparent` and `tracestate`
metadata. Redis publish and worker consume paths use this metadata for trace
continuity without exposing job IDs in Prometheus labels.

Delivery/HITL state lives in separate Postgres tables from parse jobs:
`DeliveryState` for one current state per job and `DeliveryAttempt` for each
Slack, email, Jira, S3, or Confluence attempt. These records store workflow run
IDs and artifact paths for audit/API use; Prometheus metrics intentionally keep
only low-cardinality delivery labels.

### `internal/observability`
Prometheus collector definitions and helper methods for O2 runtime metrics. The package supports custom registries in tests and a default registry for runtime wiring, so tests can assert counters/gauges/histograms without duplicate global registration failures.

O3 adds shared JSON `slog` handler setup, correlation context helpers, redaction for paths/secrets/payload/evidence fields, low-cardinality error classification, and Sentry event helpers for API panics and worker failures. Sentry tests use fake transports and do not make live network calls.

O4 adds OpenTelemetry setup helpers, in-memory exporter test support, W3C
propagation helpers, and span error helpers. Runtime OTLP export targets Jaeger
through HTTP (`http://jaeger:4318/v1/traces` in Compose).

O7 adds delivery metrics for attempts, failures, duration, pending HITL count,
and approval/rejection decisions. Labels are limited to delivery channel,
attempt status, decision, and error class; job IDs, workflow run IDs, artifact
paths, recipients, and connector object IDs stay in API payloads, logs, and
traces instead of Prometheus labels.

### `cmd/forensics`
Cobra CLI:
- `parse`: Run synchronous or asynchronous (`--async`) processing. Use `--serve` to also start the API after parsing. With Postgres enabled, each run is stored as a job.
- `worker`: Background worker listening to Redis for new jobs. Serves its own `/metrics`.
- `serve`: Start the API server standalone — no PCAP required. Used by Docker Compose.
- `keys`: Create, list, and revoke API keys. Needs database access; no endpoint creates keys.
- `unmask`: Show the real values behind masked tokens. Runs only in a terminal. Reads Postgres directly, or asks the API with `--api-url` and a key typed at the prompt. Each lookup is recorded in `token_lookups`.
- `mcp`: Serve masked evidence to an MCP client over stdin and stdout. Logs go to stderr, unlike the other commands.

O4 initializes tracing in `parse`, `worker`, and `serve`. The worker extracts
queue trace context and emits child spans for job processing, parser,
enrichment, output writes, Postgres persistence, and job completion.

O6 starts an optional pprof listener in `worker` mode when profiling is enabled.
`serve` mode uses the API server's gated pprof routes instead.

---

## AI Agent Architecture (Python)

Located in `python/src/wiremind/`:

- **`client.py`**: Async Python client for the Go REST API. Evidence calls accept `job_id` and `limit`, and log `evidence_truncated` when the limit is reached.
- **`state.py`**: `ForensicsState` definition for LangGraph orchestration. `findings` has an additive reducer, so graph nodes must return only their new findings.
- **`main.py`**: Runs the agents. With `--job-id`, it analyzes one job and saves the result to `/api/v1/jobs/{id}/findings`.
- **`agents/specialists.py`**: Fixed rules; no AI model is called today. Each finding carries the `flow_id` and capture time of its evidence. Each agent reads from its dedicated API endpoint. The Go API returns enriched wrapper structs — protocol events are nested under an `event` key, and flow details are nested under `flow`. Specialists must read these nested paths:

O4 Python tracing lives in `python/src/wiremind/tracing.py`. The Python client
injects W3C trace headers into Go API calls, the orchestrator records
`orchestrator_run` plus specialist/correlation/report spans, tools record
`tool_call` spans, and RAG queries record `rag_lookup` spans without storing raw
query text.

O5 AI observability lives in `python/src/wiremind/ai_observability.py`. It
defines the normalized finding/verdict envelope used by specialists:
`trace_id`, `run_id`, `job_id`, `agent`, `finding_id`, severity, raw confidence,
optional calibrated confidence, evidence refs, MITRE refs, tool trace summary,
and critique status. The adapter preserves legacy fields such as `confidence`,
`type`, `description`, `src_ip`, and `dest_ip` so correlation and reporting
continue to work while the richer contract is adopted.

The O5 agent trace recorder appends deterministic `reason`, `tool_call`,
`observation`, `decision`, `finding_emitted`, `error`, and `budget_exhausted`
events to `ForensicsState.agent_trace` with monotonic sequence numbers and
redacted payload summaries. The tool decorator records allow/deny decisions,
argument validation failures, latency, result size, API error class, and
nested-shape warnings without using raw packet payloads or full PCAP paths.

O5 also adds local deterministic quality helpers for finding precision/recall,
severity correctness, evidence completeness, MITRE mapping correctness,
duplicate rate, false-positive suppression impact, RAG recall@k/MRR/empty-store
behavior, and confidence calibration metrics. These are local test/runtime
helpers, not external RAGAS or Vertex AI Evaluation integrations.

    | Agent | API endpoint | Key fields read |
    |---|---|---|
    | `DNSAgent` | `/api/v1/dns` | `event.questions[].name`, `event.rcode` |
    | `TLSAgent` | `/api/v1/tls` | `event.sni`, `event.cipher_suites[]`, `sni_threat.is_malicious` |
    | `HTTPAgent` | `/api/v1/http` | `event.user_agent`, `event.host`, `host_threat.is_malicious` |
    | `LateralMovementAgent` | `/api/v1/flows` | `flow.src_ip`, `flow.src_port`, `flow.dst_ip`, `flow.dst_port`, `src_threat.is_malicious`, `dst_threat.is_malicious` |
    | `BeaconingAgent` | `/api/v1/flows` | `is_beacon`, `beacon_interval_s`, `beacon_jitter` (all top-level) |

    Detection logic per agent:
    - `DNSAgent`: NXDOMAIN responses, and names that look random (`agents/dns_names.py`). A random registered domain is `DNS_DGA_SUSPICION` (T1568.002); a random subdomain of 30 or more characters is `DNS_TUNNEL_SUSPICION` (T1071.004). Each name is reported once per run. Names under 12 characters and names made of real words are not detected.
    - `TLSAgent`: Weak/deprecated cipher suites (RC4), IOC-matched SNI hostnames.
    - `HTTPAgent`: CLI user-agents (`curl`, `python-requests`), IOC-matched request hosts.
    - `LateralMovementAgent`: SMB/RPC (445/135/139) between two internal addresses, in either stored order. Each client, server, and port is one `LATERAL_MOVEMENT_SMB` finding at low severity, because Windows clients do this all day. A known-bad address at either end is `FLOW_MALICIOUS_DESTINATION` at high severity.
    - `BeaconingAgent`: Flows flagged `is_beacon=true` by the Go engine; confidence derived from `beacon_jitter` (lower jitter = more regular = higher confidence).

### AI Cost Accounting

The current specialists are mostly deterministic heuristics over Go API data.
O5 adds local provider-neutral cost telemetry scaffolding in Python. Future
model-backed reasoning, RAG, critique, report, and fallback calls must continue
to use the provider-neutral cost plan in [AI_COSTING.md](AI_COSTING.md).

Implemented O5 boundaries:

- The Python `BudgetLedger` reserves estimated spend, emits
  `budget_available`, `reserved`, `reconciled`, `budget_exhausted`,
  `unknown_pricing`, and `incomplete_usage` events, and fails closed for
  over-budget or unknown-pricing fake-provider calls.
- Cost records include provider, model, model tier, purpose, prompt tokens,
  completion tokens, cached tokens, estimated cost, actual cost, pricing
  version, budget remaining, skipped-call reason, fallback reason, retry count,
  terminal provider, quality delta, and cost delta.
- The local cost metrics recorder uses low-cardinality labels:
  provider, model tier, agent class, and purpose. It deliberately excludes
  `job_id`, raw IPs, domains, paths, prompts, and packet evidence.
- AI Sentry context helpers attach run, job, agent, trace, provider, budget
  state, tool name, and redacted evidence counts.

Remaining boundaries:

- Pricing catalog/config loading, live provider calls, durable Postgres/API
  cost history, report/UI exposure, and Grafana/Prometheus AI cost panels remain
  future work.

---

## Tests

For the current command matrix and known local blockers, see
[TESTING.md](TESTING.md). The summary below names the main test ownership areas.

| Package | Responsibility | Fixture |
|---|---|---|
| `internal/parser` | Packet-to-Event accuracy | `chargen-tcp.pcap` |
| `internal/enrichment` | IOC, Threat Intel, Stats logic | Mocks (httptest) |
| `internal/store` | GORM/PostgreSQL persistence | SQLite (CGO-free), plus Postgres with `-tags integration` |
| `internal/masking` | Nothing identifying leaves unmasked | Markers planted in every model field |
| `internal/api` | REST endpoint validation | httptest.ResponseRecorder |
| `python/tests` | Agent reasoning & API client | pytest + respx |

Run all Go tests: `go test ./...`
Run AI tests: `python -m pytest python/tests/`

---

## Key Design Decisions

1.  **Go for Speed, Python for Brains**: High-speed packet processing and database management in Go. Complex reasoning and LLM orchestration in Python via LangGraph.
2.  **REST-First Integration**: The Go and Python components communicate over a clean, documented REST API, allowing them to scale independently.
3.  **Distributed by Default**: Use of Redis for job queuing allows the system to scale horizontally from a single CLI tool to a distributed cluster of workers.
4.  **Mono-repo Workflow**: Both Go and Python live in one repository to ensure API consistency. Each is managed in its native JetBrains IDE (GoLand/PyCharm).
5.  **Offline-Friendly**: Offline PCAP parsing is pure-Go, removing the requirement for `libpcap` on Windows/Linux for forensic analysis of existing files.
6.  **Schema-on-Write**: Findings are immediately structured and persisted to PostgreSQL, ensuring an immutable audit trail for forensic investigations.

---

## E2E Fixes Applied (initial bring-up)

These non-obvious fixes were required to get the pipeline working end-to-end from scratch:

| Area | File | Problem | Fix |
|---|---|---|---|
| Build | `Dockerfile` | `go.mod` requires Go 1.24 but image used 1.22 | Changed base image to `golang:1.24-alpine` |
| CLI | `cmd/forensics/main.go` | `parse --serve` required a `--file` arg, container exited immediately | Added standalone `serve` cobra command |
| Docker | `docker-compose.yaml` | `forensics`/`worker` raced with Postgres startup | Added `pg_isready` healthcheck; `depends_on: condition: service_healthy` |
| Docker | `docker-compose.yaml` | Jaeger v1 EOL warning | Changed to `jaegertracing/jaeger:latest` (v2) |
| Migration | `internal/store/postgres.go` | Concurrent `AutoMigrate` from two containers caused `duplicate key` on `pg_type` | Added Postgres advisory lock (`pg_advisory_lock`) |
| Migration | `internal/store/postgres.go` | GORM created backwards FK (`flows → enriched_flows`) | Added `DisableForeignKeyConstraintWhenMigrating: true` |
| Persistence | `internal/store/postgres.go` | GORM `Save()` re-inserted associations, hitting unique constraints | Replaced with `clause.OnConflict{DoNothing: true}` + `Omit(clause.Associations)` |
| Persistence | `internal/enrichment/pipeline.go` | `EnrichedFlow.FlowID` never set — all 194 flows had empty ID, only 1 row inserted | Added `FlowID: f.FlowID` when constructing `EnrichedFlow` |
| Types | `internal/models/ip.go` (new) | pgx returns `inet` columns as `string`; `net.IP` has no `sql.Scanner` | Created custom `IPAddr` type with `sql.Scanner` / `driver.Valuer` |
| Types | `internal/models/flow.go`, `events.go` | `gorm:"type:inet"` with `net.IP` caused scan errors | Changed to `gorm:"type:text"` with `IPAddr` |
| Python | `python/pyproject.toml` | `sentry_sdk` import failed — missing from dependencies | Added `sentry-sdk = "^2.0.0"` |
| Python | `python/src/wiremind/agents/specialists.py` | All 5 specialists used flat field names (`log.get("query")`) but API returns nested structs (`event.questions[].name`) | Updated all agents to read correct nested paths; added IOC-based detection rules |
