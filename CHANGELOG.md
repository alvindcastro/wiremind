# Changelog

## Unreleased

### 2026-12-24 - A Malformed TLS Packet No Longer Stops Wiremind

What:
- The TLS parser reads only the versions that are really in the packet.

Why:
- A list of versions cut off at the end of a packet made it read too far. That stopped the whole process, and one packet was enough.

How:
- Rebuild the `forensics` and `worker` images.
- A new fuzz test feeds the parser random payloads. See [docs/TESTING.md](docs/TESTING.md).

### 2026-12-24 - The API Contract Matches The API

What:
- `docs/openapi.yaml` now describes DNS, TLS, HTTP, and ICMP events, flows, and flow health as the API sends them.
- Replies for blocked indicators and live captures use `id` and `created_at`, as the contract always said. They used to send `ID`, `CreatedAt`, `UpdatedAt`, and `DeletedAt`.
- A test compares every response schema with its Go type.

Why:
- The UI builds its types from the contract. Columns on its DNS, TLS, and HTTP pages were always empty, and nothing reported it.

How:
- Regenerate your types if you use the contract. Rebuild `wiremind-ui` to get the fixed pages.
- Checked against a real capture: every value in the live answers fits the contract.

### 2026-12-24 - The UI Sends A Key (M6, Step 3)

What:
- The UI, in its own repository, asks for an API key when the API requires one, and sends it with each request.
- Its pages say why a request failed. Two of them used to show an empty table.

Why:
- Setting `API_KEYS_REQUIRED=true` locked the UI out.

How:
- Rebuild `wiremind-ui` before you require keys. Nothing changes while they are optional.

### 2026-12-24 - Passwords And Job Folders (M6, Step 2)

**Before you update:** Compose now needs `DB_PASSWORD`, `REDIS_PASSWORD`, and
`GRAFANA_PASSWORD` in `.env`, and an existing database needs its password changed once. The
steps are in [docs/RUNBOOK.md](docs/RUNBOOK.md#passwords).

What:
- No password is left in the Compose file or `config/config.yaml`. Compose stops and names the one that is missing. Redis has a password for the first time.
- Queued jobs may read only from `data` and write only to `output`, plus folders you add with `JOB_INPUT_DIRS` and `JOB_OUTPUT_DIRS`. The API answers `400` for anything else, and the worker refuses the job.
- Database passwords can contain spaces, quotes, and backslashes. An empty one no longer breaks the connection settings.

Why:
- The Postgres and Grafana password was in this public repository, and Redis had none, so API keys alone protected nothing from other programs on the machine.
- Anyone who could submit a job could make the worker read or write any file in its container.

How:
- `..` and links are followed before the folders are compared. The worker repeats the check, because a job can be put in Redis without the API.
- `forensics parse` can still use any path. With `--async`, the job folders apply.

### 2026-12-24 - Current Queue Numbers

What:
- The API checks the queue, workers, Postgres, and Redis every 15 seconds and updates `/metrics`. Before, those numbers changed only when someone called `/health`, and nothing in Compose does.
- The number of deliveries waiting for approval is right after the API restarts. It used to go back to 0.
- If Redis is down when the API starts, `/health` says so. It used to fail with a `500`.
- `/health` answers within about 5 seconds when Postgres is frozen. It used to wait for as long as Postgres did.

Why:
- `WiremindNoActiveWorkers` could fire while workers were running, and the dependency alerts missed a database or Redis outage that nobody looked at.

How:
- The check runs beside the requests, not while answering `/metrics`. A slow database can't make the API look down to Prometheus.
- Postgres and Redis each get their own 5 seconds, so a frozen Postgres doesn't make the workers look gone.
- `docs/TESTING.md` explains how to run a separate test stack beside your own, which is how that was found.

### 2026-12-24 - Worker Metrics

What:
- `forensics worker` serves `/metrics`, and Prometheus reads every worker. The Grafana panels for parsing, enrichment, threat intel, and finished jobs now include queued captures.
- The address is `worker_metrics_addr`, or `WORKER_METRICS_ADDR`. The default is `127.0.0.1:8766`. In Compose the page is open to the other containers only.

Why:
- The worker counted its work, but nothing could read the numbers. After a queued capture of 11,562 packets, Prometheus still had 0.

How:
- The page leaves out the queue and delivery numbers, because only the API keeps them. A worker would report zero active workers and set off `WiremindNoActiveWorkers`.
- If the port is taken, the worker logs it and keeps taking jobs.
- The packet and flow panels add up all processes.

Setup:
- Rebuild and recreate `worker`, and recreate `prometheus` so it reads the new target.

### 2026-12-24 - Diagrams

What:
- `docs/DIAGRAMS.md` has 12 Mermaid diagrams, drawn from the code. They replace the text drawing in `docs/ARCHITECTURE.md`, which left out jobs submitted through the API.
- `docs/MASKING.md` no longer says the API has no login.
- `README.md`, `AGENTS.md`, `docs/PLANNING.md`, and three other pages no longer say the agents use ChromaDB, and Phase 7 is back to in progress. The agents never connect to it.

Why:
- Drawing the system showed two problems, now in `docs/REPO_HOUSEKEEPING.md`: the worker's metrics never reach Prometheus, and internal names would be sent to VirusTotal and AbuseIPDB once their keys are set.

### 2026-12-24 - API Keys (M6, Step 1)

What:
- `forensics keys` creates, lists, and revokes API keys. Each has a name, an expiry date, and any of five permissions: `masked`, `read`, `write`, `admin`, and `unmask`.
- Keys are optional. `API_KEYS_REQUIRED=true` refuses requests without one. The UI cannot send a key yet, so it stops working with that setting.
- `POST /api/v1/jobs/{id}/unmask` and `forensics unmask --api-url` look up tokens without database access. They always need a key with `unmask`.
- The agents and `forensics mcp` send the key in `WIREMIND_API_KEY`.
- Each request's log line names the key. Refused requests count in `wiremind_auth_failures_total`, so the existing alert now works.

Where:
- `internal/apikey`, `internal/api/auth.go`, `internal/store/apikeys.go`, `cmd/forensics/keys.go`, `docs/openapi.yaml`
- New table `api_keys`, and a `key_name` column in `token_lookups`. Both are added at startup.

Why:
- The API had no login, so nobody else could use it safely, and an AI client could read raw evidence through it.

How:
- Every endpoint names its permission, in the code and in the contract. A test checks each one with no key, with every other permission, and with only its own.
- On the 2024 exercise capture, a `masked` key read every endpoint it could. None of 402 real values appeared.
- The database holds only a hash of each key.

### 2026-12-24 - Automatic Checks On GitHub

What:
- Every pull request, and every change to `main`, runs the Go, Postgres, and Python tests, validates the API contract and Compose files, and builds both images.

Where:
- `.github/workflows/ci.yml`, `docs/TESTING.md`

Why:
- The Go image could not be built from `main` for months, and nobody noticed.

### 2026-12-24 - Docker Image Builds Again

What:
- The Go image builds. `.dockerignore` left out `docs/`, which holds the OpenAPI file the API embeds. `main` has the same fault.
- `.env`, captures, output, and logs no longer enter the build. They were copied into a temporary layer, not the finished image.
- `CORS_ALLOWED_ORIGINS` in `.env` now reaches the API container.

Where:
- `.dockerignore`, `docker-compose.yaml`, `deploy/docker_context_test.go`, `deploy/network_exposure_test.go`

Why:
- Earlier checks built the program outside a container, so nothing noticed.

How:
- A test compares every source file the program needs with `.dockerignore`.

### 2026-12-24 - Postgres Port Setting And Podman

What:
- `POSTGRES_HOST_PORT` sets the port Postgres uses on your machine. The default is still 5432.
- The runbook explains how to use Podman instead of Docker.

Where:
- `docker-compose.yaml`, `docs/RUNBOOK.md`, `docs/TROUBLESHOOTING.md`

Why:
- Wiremind could not start next to another project that uses port 5432.

How:
- The address is still fixed to `127.0.0.1`, so the setting cannot open the database to other machines.
- The core services and the agents ran the 2024 exercise capture on Podman, with Postgres 15. The monitoring services were not tested.

### 2026-12-24 - One Branch Per Task

What:
- New work starts on a short branch from `main` and comes back through a pull request. `feat/otel` was the last long branch.

Where:
- `docs/DEVELOPER_GUIDE.md`, `AGENTS.md`

Why:
- `feat/otel` grew to about 150 changed files without ever being pushed, so one disk held the only copy and it was hard to review.

### 2026-12-24 - Token Lookup

What:
- Added `forensics unmask --job <job_id> <token>...`, which shows the real values behind masked tokens.

Where:
- `cmd/forensics/unmask.go`, `internal/store/unmask.go`, `internal/models/config.go` (new `token_lookups` table)

Why:
- An answer such as "ip-private-1292… looks suspicious" was of little use without a way to find the host.

How:
- It runs only in a terminal, so an AI client doesn't use it by accident. A program can imitate a terminal, so this is a guard rail, not a lock.
- It reads the database directly. No API endpoint or MCP tool can undo the masking.
- Each requested token is recorded before anything is shown.

### 2026-12-24 - Lateral Movement In Both Directions

What:
- The lateral movement agent finds SMB and RPC between internal hosts whichever address sorts first. It used to miss the flow when the server came first, which was all 18 flows in the 2024 exercise capture.
- A known-bad address is reported at either end of a flow, not only the second.
- SMB and RPC findings are low severity, and each client, server, and port is reported once with the number of connections. They used to be medium, one per flow.
- Public `172.*` addresses no longer count as internal. Private IPv6 addresses do.

Where:
- `python/src/wiremind/agents/specialists.py`

Why:
- Flows store their two addresses in sorted order, and the agent took the second one for the server.

How:
- The 2024 exercise capture now gives 17 findings: 14 failed lookups, and one workstation using three SMB/RPC ports on its domain controller.

### 2026-12-24 - M5 MCP Server

What:
- Added `forensics mcp`, a read-only MCP server for Claude Code and other clients, with seven tools: `list_jobs`, `capture_overview`, `search_flows`, `search_events`, `get_flow`, `investigate_host`, and `get_findings`.
- Added `/api/v1/masked/` endpoints that return evidence with addresses and names replaced by tokens. They page with a cursor and refuse real addresses.
- Masked flows call their ends `ip_a` and `ip_b`. The parser stores them in sorted order, so "source" and "destination" were misleading.
- `POST /api/v1/jobs/{id}/findings` rejects free text in `cipher`. It was the one finding field that could have carried a hostname through masking.

Where:
- `internal/mcpserver/`, `cmd/forensics/mcp.go`, `internal/api/masked.go`, `internal/store/scan.go`, `internal/masking/`, `internal/api/findings.go`
- `docs/MCP_SERVER.md`, `docs/openapi.yaml`

Why:
- An analyst can ask questions in plain language without the capture's contents reaching the model provider.

How:
- The API does the masking. The MCP process never holds the key or raw evidence, and can only call `/api/v1/masked/`.
- Checked on the 2024 exercise capture: 120 tool calls, 866 real values, none leaked. Claude Code connects to it.

Known limits:
- An AI client with a shell can still read the raw API or a PCAP. `docs/MCP_SERVER.md` says how to start Claude Code without one.
- There is no way to look up a token yet.
- Not tested in Docker, or in a real investigation with a model.

Found on the way:
- The lateral movement agent misses SMB and RPC flows when the server's address sorts first. Not fixed yet; logged in `docs/REPO_HOUSEKEEPING.md`.

### 2026-12-24 - DNS Names Judged By Randomness

What:
- The DNS rule looks at how random a name is instead of flagging every name over 30 characters. On the 2024 exercise capture, findings went from 54 to 14: all 40 length alarms are gone, and the 14 failed lookups remain.
- Added `DNS_TUNNEL_SUSPICION` for long subdomains that look like encoded data. `DNS_DGA_SUSPICION` now means a random registered domain, and maps to ATT&CK T1568.002.
- A suspicious name is reported once per run. A lookup and its response used to give two findings.

Where:
- `python/src/wiremind/agents/dns_names.py`, `python/src/wiremind/agents/specialists.py`, `python/src/wiremind/ai_observability.py`

Why:
- All 40 alarms were ordinary Active Directory and Microsoft names.

How:
- Real names are made of common letter pairs and random ones are not. The pairs were learned from ranks 1 to 50,000 of the Tranco list of popular domains.
- On ranks 200,001 to 400,000, 0.44% are flagged. Generated names of 12 or more letters, or letters and digits, are caught 93 to 100% of the time. Hexadecimal names of 12 characters are caught 72% of the time.

Not verified:
- The rule has not been tried on a capture of real malware.

### 2026-12-24 - Only The UI Can Use The API From A Browser

What:
- The API answers `403` to websites other than the Wiremind UI. It used to accept every site.
- It also refuses requests for a public host name, so a site cannot point its own name at `127.0.0.1` to get in.
- `CORS_ALLOWED_ORIGINS` replaces the list in `config/config.yaml`. It used to add to it, so it could never remove `*`.

Where:
- `internal/api/server.go`, `config/config.go`, `config/config.yaml`

Why:
- The API has no login. Any page open in the user's browser could read evidence or submit jobs through their machine.

How:
- Ports 3001 and 5173 on `localhost` and `127.0.0.1` are allowed by default. A UI on any other address must be added.
- An empty list now allows no other site. It used to allow all of them.

### 2026-12-24 - Ports Open To This Machine Only

What:
- All 14 ports published by Compose are bound to `127.0.0.1`.
- `forensics serve` listens on `127.0.0.1` by default instead of every network interface. Added `tool_server_host` / `TOOL_SERVER_HOST`; the Docker image sets it to `0.0.0.0` so other containers can connect.

Where:
- `docker-compose.yaml`, `docker-compose.override.yaml`, `Dockerfile`
- `config/config.go`, `config/config.yaml`, `internal/api/server.go`

Why:
- The API has no login, Redis has no password, and Postgres and Grafana use a default one. Anyone on the same network could read the evidence.

How:
- `deploy/network_exposure_test.go` fails if a port is published to the network again.
- Existing containers keep their old ports until they are recreated.

Not verified:
- The Compose stack was not started with these changes, because Docker was not available.

### 2026-12-24 - Documentation Audit

What:
- Checked every guide against the code after M0 to M4.
- Added `docs/MASKING.md`, database upgrade steps, a findings workflow, seven troubleshooting entries, and a list of backend changes for the UI.
- Corrected claims that were not true: the agents don't need `ANTHROPIC_API_KEY`, call no AI model, and don't check DNS names against threat feeds.

Where:
- `README.md`, `AGENTS.md`, and most guides under `docs/`

### 2026-12-24 - M4 Stored Findings

What:
- Added `GET` and `POST /api/v1/jobs/{id}/findings`. The agents save their results there when run with `--job-id`. Without it, results are only logged.
- Every finding has the `flow_id` and capture time of its evidence. The report timeline used to say "Unknown Time" for every entry.
- DNS response codes use the documented short names. The parser stored "Non-Existent Domain", so the `DNS_NXDOMAIN` rule never matched. The agents still accept the long name in older evidence.
- Fixed attack chain nodes that had no source address and could point to the wrong finding.

Where:
- `internal/api/findings.go`, `internal/store/findings.go`, `internal/models/finding.go`, `internal/parser/dns.go`, `internal/masking/views.go`
- `python/src/wiremind/agents/`, `python/src/wiremind/client.py`, `python/src/wiremind/main.py`
- `docs/openapi.yaml`

How:
- Saving the same run again replaces it, so a retry is safe. Older runs are kept, and `GET` returns the newest.
- The 2024 exercise capture now gives 54 findings: the 40 from M3 plus 14 failed lookups.

### 2026-12-24 - Evidence Masking

What:
- Added `internal/masking`, which turns evidence into records that are safe to send to a cloud model. Nothing uses it yet; the MCP server will.
- Added a masking key shared by every user of a database, in its own `masking_keys` table.

Where:
- `internal/masking/`, `internal/store/masking_key.go`, `internal/models/config.go`

Why:
- An MCP client sends tool results to its model provider. Captures hold addresses, hostnames, URLs, and credentials.

How:
- Values become keyed tokens that stay the same within a job, so a model can still follow a host. Different jobs give different tokens.
- Checked on the 2024 exercise capture: none of its addresses, full hostnames, or URLs appeared in the masked output.

### 2026-12-24 - M3 Agent Correctness

What:
- Fixed the agent graph multiplying its findings. Four distinct problems were reported as 240 findings, and the attack chain and summary were inflated too.
- Added `--job-id` / `WIREMIND_JOB_ID` so the agents can analyze one capture.
- The Python client requests up to 10,000 records per evidence type and logs `evidence_truncated` at the limit. It previously received the API default of 100 without noticing.

Where:
- `python/src/wiremind/agents/orchestrator.py`, `python/src/wiremind/agents/specialists.py`
- `python/src/wiremind/client.py`, `python/src/wiremind/main.py`
- `python/tests/test_orchestrator.py`, `python/tests/test_client.py`

Why:
- Every graph node returned the full findings list, and the additive LangGraph reducer appended it again, doubling the total at each of the 7 nodes. The published figure of 2,816 findings came from this. The same capture now gives 40.

### 2026-12-24 - M2 Query Correctness

What:
- `/dns?query=` works. It filtered on a column that does not exist and always failed.
- `/threats` returns flows tied to a known-bad IP or domain, or flagged as beacons, each with `threat_reasons`. It accepts `job_id`.
- High entropy alone no longer makes a flow a threat. In the 2024 exercise capture that rule flagged 109 of 194 flows, all TLS, Kerberos, LDAP, SMB, or RPC.
- `/stats` counts stored evidence and accepts `job_id`. Under `forensics serve` it always returned zeros.
- HTTP events carry their capture time instead of `0001-01-01`.
- NUL or invalid UTF-8 bytes in captured TLS and HTTP text are replaced with U+FFFD. One such byte used to make Postgres reject the whole job's evidence.

Where:
- `internal/store/threats.go`, `internal/store/postgres.go`, `internal/models/enriched.go`
- `internal/api/server.go`, `internal/parser/http.go`, `docs/openapi.yaml`

### 2026-12-24 - M1 Job Scoping

What:
- Added `job_id` to all stored evidence. The `job_id` filters were documented as working but failed on every endpoint.
- Flows are unique per job and flow ID. A later capture used to lose every flow that shared a 5-tuple with an earlier one.
- `forensics parse` stores its run as a job, and the worker creates the missing row for `parse --async` jobs.
- Added Postgres integration tests behind the `integration` build tag.
- Anchored the `forensics` and `output/` ignore rules. They also matched `cmd/forensics` and `internal/output`, so `cmd/forensics/profiling.go` was never committed and a clean checkout did not compile.

Where:
- `internal/models/enriched.go`, `internal/models/flow.go`, `internal/store/postgres.go`
- `cmd/forensics/jobs.go`, `cmd/forensics/main.go`, `internal/output/writer.go`, `.gitignore`

How:
- The migration runs at startup and was checked against a database created by the previous code. Older evidence keeps an empty `job_id`.

### 2026-12-24 - M0 Toolchain And Dependencies

What:
- Go 1.24 to 1.26 in `go.mod`, and the Docker build image to Go 1.27.
- Updated direct Go dependencies: OpenTelemetry 1.48, Sentry 0.50, Prometheus client 1.25, go-redis 9.24, Cobra 1.10, GORM 1.31.2.
- Python floor raised to 3.12, matching the docs and Docker image. LangGraph 0.0.30 to 1.3, Sentry SDK 2 to 3, structlog 24 to 26, httpx 0.27 to 0.29, pytest 8 to 9.
- Replaced `langchain` with `langchain-core`, the only part in use, and removed the unused `fastapi` and `uvicorn`.
- Added `docs/MCP_ROADMAP.md` and `docs/MCP_NETWORK_GUIDE.md`.

Why:
- Go 1.24 no longer receives upstream fixes, and the MCP Go SDK needs 1.25 or newer. The old Python pins conflicted with the MCP packages and failed `test_orchestrator_run`.

Not verified:
- The Docker images were not rebuilt, because Docker was not available.

### 2026-05-08 - O8 Smoke, Operations, And Failure Drills

What:
- Added O8 Prometheus alert definitions for auth failure spikes, rate-limit spikes, AI budget exhaustion, and delivery failures.
- Expanded runbook smoke expectations with the full O8 alert list, dashboard panel expectations, failure drills, and blocked live-smoke notes.
- Marked O8 complete in observability, phase, checklist, and agent status docs while preserving placeholders for runtime features that do not exist yet.

Where:
- `deploy/prometheus/rules/wiremind-alerts.yml`
- `deploy/observability_config_test.go`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_AGENTS.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- O8 required exact operator checks for health, metrics, logs, tracing, dashboards, alerts, and failure drills before calling the observability hardening track operationally usable.
- Delivery failures have real O7 backend metrics now, while auth/rate-limit and AI budget alerts needed source-controlled reserved alert names without pretending their runtime exports exist.

How:
- Added a failing deploy config test for the missing O8 alert names first.
- Added the new alert rules to the existing Prometheus rule file using low-cardinality metric names.
- Updated runbook drills with Docker Compose, curl, Prometheus, Redis, delivery API, and pytest commands.
- Documented live-smoke blockers for Sentry credentials, Phase 9A auth/rate metrics, O5 Prometheus cost export, and missing local `pcap.h`.

### 2026-05-08 - O7 Delivery And Workflow Observability

What:
- Added a separate delivery/HITL observability model so analyst approval/rejection no longer competes with parse `Job.status`.
- Added delivery state and attempt persistence for n8n workflow run IDs, retry counts, last error classes, artifact paths, Slack/email/Jira/S3/Confluence channels, and dry-run/retry paths.
- Added API endpoints for `GET/PATCH /api/v1/jobs/{id}/delivery` and `POST /api/v1/jobs/{id}/delivery/attempts`.
- Added low-cardinality Prometheus delivery metrics for attempts, failures, duration, pending HITL count, and HITL decisions.
- Added Grafana delivery panels for failures and HITL decisions.
- Resolved the `analyst_rejected` mismatch by documenting rejection as `DeliveryState.status=rejected`, not a `Job.status`.

Where:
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
- `docs/ARCHITECTURE.md`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/API_PLAN.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/CODEX_AGENTS.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_TASK_PROMPTS.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- O7 required n8n, HITL, and report delivery to be measurable and diagnosable before real connector credentials are wired.
- Operators needed workflow run IDs, artifact paths, retry/error state, approval/rejection history, and delivery metrics without creating high-cardinality Prometheus labels.
- The previous Phase 9 wording implied `analyst_rejected` might be a parse job status, which conflicted with the existing OpenAPI and Go `Job.status` contract.

How:
- Ran parallel Codex explorer agents to inspect API/store contract seams and metrics/dashboard patterns.
- Added failing store, API/OpenAPI, metrics, and dashboard tests before production changes.
- Implemented `DeliveryState` and `DeliveryAttempt` models, migrated them through GORM, and added narrow store methods.
- Added delivery API handlers that keep parse job status unchanged, record structured delivery logs, and update delivery metrics.
- Reused existing Prometheus/Grafana conventions and added dashboard config assertions for the new O7 panels.

### 2026-05-08 - O6 Profiling And Resource Visibility

What:
- Added disabled-by-default Go profiling config with `PROFILING_ENABLED`, `PROFILING_ADMIN_TOKEN`, and `PROFILING_LISTEN_ADDR` overrides.
- Added gated pprof routes for `forensics serve`; loopback requests are allowed and remote/proxied requests require `X-Profiling-Token`.
- Added a separate optional pprof listener for `forensics worker` so API and worker profiles can be collected independently.
- Added cAdvisor to Compose, Prometheus cAdvisor scraping, Pyroscope service provisioning, a Pyroscope Grafana datasource, and the Wiremind Resource Visibility dashboard.
- Documented safe profiling commands, resource dashboard expectations, and remaining O6 boundaries for Python profiling and LLM spend panels.

Where:
- `config/config.go`
- `config/config.yaml`
- `config/config_test.go`
- `internal/api/pprof.go`
- `internal/api/server.go`
- `internal/api/server_test.go`
- `cmd/forensics/profiling.go`
- `cmd/forensics/profiling_test.go`
- `cmd/forensics/main.go`
- `Dockerfile`
- `docker-compose.yaml`
- `deploy/prometheus.yml`
- `deploy/observability_config_test.go`
- `deploy/grafana/provisioning/datasources/datasources.yml`
- `deploy/grafana/dashboards/wiremind-resource-visibility.json`
- `README.md`
- `docs/ARCHITECTURE.md`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/AI_COSTING.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/PLANNING.md`
- `docs/CODEX_AGENTS.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_TASK_PROMPTS.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- O6 required CPU, memory, parser cost, worker cost, and profiling visibility without exposing unsafe profiling endpoints in production.
- Operators needed pprof disabled by default, bounded safe profiling commands, and dashboard panels backed by real container metrics instead of placeholder queries.
- Pyroscope needed a source-controlled service/datasource baseline before continuous profile ingestion can be added later.

How:
- Ran parallel Codex agents to inspect O6 requirements and existing observability/runtime seams.
- Added failing config, API route, worker profiling, and deploy provisioning tests before implementation.
- Reused the existing API `ServeMux` and config/env patterns for the pprof gate, then added a small worker-only profiling HTTP server.
- Added cAdvisor and Pyroscope Compose services, Prometheus scrape config, Grafana datasource provisioning, and a resource dashboard validated by deploy config tests.
- Kept LLM token/spend Grafana panels deferred because O5 cost telemetry is still in-process Python data, not exported Prometheus metrics.

### 2026-05-08 - O5 AI Observability And Quality

What:
- Implemented the O5 Python AI observability baseline with normalized finding/verdict envelopes, raw and calibrated confidence fields, evidence refs, MITRE refs, tool trace summaries, and critique status.
- Added deterministic agent trace recorder events for reason, tool call, observation, decision, finding emission, errors, and budget exhaustion.
- Added tool-call observability for allow/deny decisions, argument validation failures, latency, result size, API error class, and nested Go API shape warnings.
- Added local finding-quality, RAG, confidence calibration, cost/budget, fallback metadata, and low-cardinality in-process cost metric helpers.
- Wired specialists, orchestrator state, correlation, reporting, tool registry, Python logging fields, CLI finding logs, and AI Sentry context helpers to the O5 contract while preserving legacy finding fields.
- Updated specialist and E2E fixtures to use nested Go API wrappers.
- Documented remaining O5 boundaries: live provider calls, env-backed pricing catalogs, durable API/UI run history, report cost sections, and Prometheus/Grafana AI cost panels remain future work.

Where:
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
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/AI_COSTING.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/PHASE3.md`
- `docs/AI_ROADMAP.md`
- `docs/ARCHITECTURE.md`
- `docs/RUNBOOK.md`
- `docs/PHASE8.md`
- `docs/PHASE9.md`
- `docs/CODEX_AGENTS.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- O5 required AI findings to be explainable, measurable, cost-visible, and safe to inspect before adding more LLM autonomy.
- Operators needed run/finding correlation, redacted trace events, local quality metrics, budget exhaustion metadata, and fallback/cost visibility without live LLM, Sentry, ChromaDB cloud, or network calls.
- Python specialists and E2E tests needed to stay aligned with the nested Go API wrapper contract.

How:
- Ran parallel Codex explorer agents to inspect Python AI seams and documentation sync points.
- Added failing pytest coverage for the finding envelope, trace recorder, tool observability, quality/RAG/calibration evals, cost budget events, low-cardinality cost metrics, nested specialist fixtures, and nested E2E fixtures before implementation.
- Implemented a focused `ai_observability` module and adapted existing specialists/tools instead of rewriting the LangGraph flow.
- Preserved legacy finding fields for correlation/reporting compatibility while adding O5 envelope fields.
- Syntax-checked touched Python files with `python3 -m py_compile`, installed temporary test dependencies under `/tmp/wiremind-o5-deps`, and ran the full Python pytest suite.

### 2026-05-08 - O4 Distributed Tracing

What:
- Implemented O4 OpenTelemetry tracing for the Go API, Redis queue handoff, worker processing path, parser, enrichment, output writes, Postgres persistence, threat-intel lookups, SSE subscriptions, and Python agent runtime.
- Added configurable tracing with `tracing` YAML fields and `OTEL_*` environment overrides.
- Added W3C trace propagation through API requests and Redis job payloads using optional `traceparent` and `tracestate` fields while preserving `X-Request-ID` and `X-Trace-ID`.
- Added Python tracing hooks for API client calls, orchestrator runs, specialist agents, tools, RAG lookup, and report generation.
- Updated stale Python fixtures to preserve nested Go API wrapper shapes.
- Wired Compose services to export OTLP HTTP traces to Jaeger.
- Documented remaining O4 boundaries: durable Redis ack/fail/retry spans, provider fallback spans, and n8n delivery handoff spans need future feature contracts.

Where:
- `config/config.go`
- `config/config.yaml`
- `config/config_test.go`
- `internal/observability/tracing.go`
- `internal/observability/tracing_test.go`
- `internal/api/middleware.go`
- `internal/api/server.go`
- `internal/api/server_tracing_test.go`
- `internal/queue/redis.go`
- `internal/parser/pcap.go`
- `internal/enrichment/pipeline.go`
- `internal/enrichment/threatintel.go`
- `internal/output/writer.go`
- `cmd/forensics/main.go`
- `docker-compose.yaml`
- `go.mod`
- `go.sum`
- `python/pyproject.toml`
- `python/src/wiremind/tracing.py`
- `python/src/wiremind/client.py`
- `python/src/wiremind/agents/orchestrator.py`
- `python/src/wiremind/agents/specialists.py`
- `python/src/wiremind/agents/reporting.py`
- `python/src/wiremind/knowledge/vectorstore.py`
- `python/src/wiremind/tools/base.py`
- `python/src/wiremind/tools/core.py`
- `python/src/wiremind/main.py`
- `python/tests/test_tracing.py`
- `python/tests/test_client.py`
- `python/tests/test_orchestrator.py`
- `python/tests/test_specialists.py`
- `docs/ARCHITECTURE.md`
- `docs/RUNBOOK.md`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/PHASE8.md`
- `docs/PHASE3.md`
- `docs/CODEX_AGENTS.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_TASK_PROMPTS.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- O4 required a verifiable trace for one investigation across API submission, queue propagation, worker processing, parser/enrichment, persistence, and Python agent analysis.
- Operators needed Jaeger smoke steps and env-driven OTLP config instead of a Jaeger container with no application spans.
- Tests needed in-memory exporters so span names, attributes, propagation, and error status are proven without live Jaeger or network calls.

How:
- Ran parallel Codex explorer agents for Go and Python tracing implementation maps.
- Added failing Go config/observability/API tracing tests and failing Python tracing tests before implementation.
- Added Go tracing helpers with OTLP HTTP export, in-memory test setup, W3C propagation, and span error helpers.
- Wrapped API, queue, parser, enrichment, threat-intel, output, Postgres, SSE, and worker call sites with low-cardinality span attributes.
- Added Python tracing utilities and hooked the client, LangGraph orchestrator, specialists, tool decorator, vector store, and report generator.
- Updated Compose OTEL env, runbook smoke commands, architecture notes, phase status, and active checklists after focused tests passed.

### 2026-05-08 - O3 Logs Correlation Loki And Sentry

What:
- Implemented the O3 core logging and error-reporting path for API and worker runtime behavior.
- Added JSON `slog` setup with redaction for full PCAP paths, secrets, API keys, payloads, and raw evidence fields.
- Added API request/trace correlation middleware that returns `X-Request-ID` and `X-Trace-ID`, logs access records, and propagates IDs into Redis job payloads.
- Added worker failure logging, failed job status updates when Postgres is available, low-cardinality error classes, Sentry worker failure capture, and stable fingerprints.
- Added API panic recovery with fake-transport-tested Sentry capture and redacted panic context.
- Switched Promtail from unproven `/var/log` scraping to Docker stdout service discovery for `forensics`, `worker`, and `agents`.
- Added Python `structlog` redaction and correlation-context helpers. Auth audit logs and AI agent `run_id`/Sentry context remain feature-dependent O3/O5 follow-up work.

Where:
- `internal/observability/logging.go`
- `internal/observability/logging_test.go`
- `internal/observability/sentry.go`
- `internal/observability/sentry_test.go`
- `internal/api/middleware.go`
- `internal/api/server.go`
- `internal/api/server_test.go`
- `internal/queue/redis.go`
- `cmd/forensics/main.go`
- `deploy/observability_config_test.go`
- `deploy/grafana/dashboards/wiremind-logs.json`
- `deploy/promtail.yml`
- `docker-compose.yaml`
- `python/src/wiremind/logger.py`
- `python/tests/test_logger.py`
- `docs/OBSERVABILITY_ROADMAP.md`
- `docs/RUNBOOK.md`
- `docs/PHASE8.md`
- `docs/ARCHITECTURE.md`
- `docs/CODEX_AGENTS.md`
- `docs/CODEX_PHASE_CHECKLISTS.md`
- `docs/CODEX_TASK_PROMPTS.md`
- `CHANGELOG.md`

When:
- 2026-05-08

Why:
- O3 required incident-response logs and error events that can join API requests, queued jobs, workers, Loki logs, and Sentry events without leaking sensitive packet evidence.
- The previous Promtail config scraped `/var/log` paths that did not match current container stdout behavior.
- Worker failures previously lacked consistent failed-state reporting, correlation fields, and stable Sentry grouping.

How:
- Ran parallel Codex explorer agents to inspect O3 requirements and documentation synchronization points.
- Added failing Go log-capture, fake Sentry transport, queue correlation, API recovery, and Promtail config tests before implementation.
- Added shared observability helpers for correlation IDs, JSON log handlers, redaction, error classification, and Sentry event capture.
- Wrapped API routes with correlation, access-log, and recovery middleware while preserving SSE flushing.
- Extended Redis queue jobs with optional internal `request_id` and `trace_id` fields and wired worker logs/failure capture to those fields.
- Updated Promtail and Compose to use Docker stdout discovery, then validated with `docker compose config`.
- Added Python logger helper coverage and syntax-checked it; pytest execution is blocked in this environment because pytest is not installed.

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
