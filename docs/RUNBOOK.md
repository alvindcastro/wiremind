# Wiremind — Local Runbook

Step-by-step guide to get a full end-to-end analysis running from cold start.

Related docs:

- [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) for contributor workflow and repo layout.
- [HOWTOS.md](HOWTOS.md) for short task recipes.
- [TESTING.md](TESTING.md) for focused and broad verification commands.
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for runtime and test triage.

---

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Docker Desktop | 4.x+ | With Compose v2 (`docker compose`). Podman can replace it, see [Use Podman](#use-podman-instead-of-docker). |
| Go | 1.26+ | Only needed for local (non-Docker) builds; matches `go.mod` |
| Python | 3.12+ | Only needed for local (non-Docker) agent runs |
| `libpcap` | any | Linux: `apt install libpcap-dev` · Mac: `brew install libpcap` · Windows: Npcap |

---

## 1. Clone & enter

```bash
git clone https://github.com/alvindcastro/wiremind
cd wiremind
```

---

## 2. Create your `.env` file

Create a `.env` file in the project root. Docker Compose reads it automatically.

```bash
# .env: copy this block and fill in your passwords and keys

# --- Required: passwords ---
# Compose does not start without these three. See "Passwords" below.
DB_PASSWORD=
REDIS_PASSWORD=
GRAFANA_PASSWORD=

# --- Required: Anthropic (for Python AI agents) ---
ANTHROPIC_API_KEY=sk-ant-...

# --- Optional: Threat Intel enrichment ---
# Leave blank to skip VirusTotal/AbuseIPDB lookups
# Works outside containers only: Compose does not pass these two on yet
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=

# --- Optional: Sentry error tracking ---
# Works outside containers only: Compose does not pass these on yet
SENTRY_ENABLED=false
SENTRY_DSN=
SENTRY_ENVIRONMENT=development
SENTRY_RELEASE=1.0.0

# --- Optional: OpenTelemetry tracing ---
# Compose enables this for forensics, worker, and agents with Jaeger as the OTLP target.
OTEL_ENABLED=false
OTEL_SERVICE_NAME=wiremind-go
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318/v1/traces
OTEL_TRACES_SAMPLER_ARG=1.0

# --- Optional: Go pprof profiling ---
# Disabled by default. Keep listen_addr loopback unless you intentionally expose it.
PROFILING_ENABLED=false
PROFILING_ADMIN_TOKEN=
PROFILING_LISTEN_ADDR=127.0.0.1:6060

# --- PostgreSQL (no change needed) ---
DB_ENABLED=true
DB_HOST=postgres
DB_PORT=5432
DB_USER=postgres
DB_NAME=wiremind

# --- Redis ---
REDIS_ENABLED=true
REDIS_HOST=redis
REDIS_PORT=6379
REDIS_DB=0

# --- Go API server ---
TOOL_SERVER_PORT=8765
# TOOL_SERVER_HOST=127.0.0.1   # default outside Docker; the image sets 0.0.0.0
# WORKER_METRICS_ADDR=127.0.0.1:8766   # default outside Docker; the image sets 0.0.0.0:8766
# CORS_ALLOWED_ORIGINS=http://localhost:3001,http://localhost:5173   # replaces the list in config.yaml
# JOB_INPUT_DIRS=/root/data          # folders that queued jobs may read; replaces the list in config.yaml
# JOB_OUTPUT_DIRS=/root/cases        # folders they may write to, besides the output folder

# --- GeoIP paths inside container (default — no change needed) ---
MAXMIND_DB_PATH=/root/data/GeoLite2-City.mmdb
MAXMIND_ASN_DB_PATH=/root/data/GeoLite2-ASN.mmdb

# --- Python agents ---
WIREMIND_API_URL=http://forensics:8765
```

> **Note:** `ANTHROPIC_API_KEY` is reserved for future model calls. The agents use fixed rules today and run without it.
> Apart from the three passwords, everything here is optional.

---

## 3. Download required data files

The enrichment pipeline needs three types of static data. Place them under `./data/`.

```bash
mkdir -p data/ioc
```

### 3a. GeoIP databases (MaxMind — free account required)

1. Sign up at https://www.maxmind.com/en/geolite2/signup
2. Download **GeoLite2-City.mmdb** and **GeoLite2-ASN.mmdb**
3. Place them:

```
data/
  GeoLite2-City.mmdb
  GeoLite2-ASN.mmdb
```

> If you skip this step, GeoIP enrichment is silently disabled. Everything else still works.

### 3b. IOC blocklists (free, no account needed)

```bash
# Feodo Tracker — C2 IP blocklist (Emotet, TrickBot, etc.)
curl -o data/ioc/feodo-tracker-ips.txt \
  https://feodotracker.abuse.ch/downloads/ipblocklist.txt

# URLhaus — malicious URLs/hostnames
curl -o data/ioc/abuse-ch-domains.txt \
  https://urlhaus.abuse.ch/downloads/text/

# IPsum — aggregated threat IP list (127k+ IPs)
curl -o data/ioc/ipsum-ips.txt \
  https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
```

> These paths match `config/config.yaml` exactly. If files are missing the IOC matcher starts empty (no crash).

### 3c. Sample PCAP for end-to-end testing

Pick one of the following — all are well-known public captures with rich traffic:

| PCAP | Why it's good | Download |
|---|---|---|
| **malware-traffic-analysis** (recommended) | Real C2, DNS tunneling, HTTP beaconing | https://www.malware-traffic-analysis.net/training-exercises.html |
| `2018-01-TRAFFIC.pcap` (CTF-style) | DNS, TLS, HTTP mix, manageable size | https://github.com/pan-unit42/wireshark-tutorial-decrypting-HTTPS-traffic |
| Wireshark sample captures | Clean reference traffic | https://wiki.wireshark.org/SampleCaptures |
| `chargen-tcp.pcap` | Already in repo — used by unit tests | `testdata/chargen-tcp.pcap` |

**Recommended for a first run:**

```bash
# Download a small but threat-rich exercise PCAP from malware-traffic-analysis
# (pick any exercise ZIP, extract the .pcap inside)
# Place it at:
mkdir -p data
cp /path/to/your.pcap data/sample.pcap
```

---

## 4. Start the full stack

```bash
docker compose up --build
```

This starts 15 services. First build takes ~3-5 minutes. Subsequent starts are fast.

| Service | Port | Purpose |
|---|---|---|
| `forensics` | 8765 | Go API server (standalone, no PCAP needed to start) |
| `worker` | — | Background PCAP processor. Its `/metrics` is on 8766, inside the container network only. |
| `agents` | — | Python LangGraph AI agents |
| `postgres` | 5432 (`POSTGRES_HOST_PORT`) | Persistent findings storage |
| `redis` | 6379 | Async job queue |
| `wiremind-ui` | 3001 | React dashboard served by nginx |
| `prometheus` | 9091 | Metrics scraper |
| `grafana` | 3000 | Dashboards (login: `admin` and your `GRAFANA_PASSWORD`) |
| `jaeger` | 16686 | Distributed tracing UI (v2) |
| `pyroscope` | 4040 | Profiling backend |
| `cadvisor` | 8080 | Container CPU/memory metrics |
| `chromadb` | 8000 | Vector store for AI agent memory (not used yet) |
| `loki` | 3100 | Log aggregation |
| `promtail` | — | Docker stdout log shipper |
| `n8n` | 5678 | Workflow automation |

**Startup order:** `forensics` and `worker` wait for Postgres to pass its health check (`pg_isready`) before connecting. Expect ~10s on first boot.

**Wait for the API to be ready:**

```bash
curl http://localhost:8765/health
# Expected after full compose startup:
# status is "up"; postgres and redis are "up";
# queue_depth, in_flight_jobs, retry_count, dead_letter_count,
# active_worker_count, stale_worker_count, disk_free_bytes, and disk are present.
```

---

### Who can reach the services

Every published port is bound to `127.0.0.1`, so only this machine can open them.
Containers still reach each other over the Compose network. If your containers were
created before 2026-12-24, recreate them to close the old ports:

```bash
docker compose up -d --force-recreate
docker compose ps    # every port should start with 127.0.0.1
```

To let another machine in, use an SSH tunnel instead of opening a port:

```bash
ssh -L 8765:127.0.0.1:8765 user@wiremind-host
```

`forensics serve` outside Docker follows the same rule. `TOOL_SERVER_HOST` or
`tool_server_host` in `config/config.yaml` changes it, but unless keys
are required, anyone who can connect can read all evidence.

### Passwords

`DB_PASSWORD`, `REDIS_PASSWORD`, and `GRAFANA_PASSWORD` come from `.env`, and there is no
default. If one is missing, `docker compose up` stops and names it. `ps`, `logs`, and `down`
still work.

Use a different value for each, with letters and digits only, because Compose gives `$` and
quotes a special meaning. This prints one:

```bash
openssl rand -hex 24
[guid]::NewGuid().ToString("N")    # PowerShell
```

**If your containers are older than 2026-12-24,** the database still has the password that
used to be in this public repository. Postgres and Grafana read these variables only when
they create their data, so changing `.env` isn't enough:

1. Put the three new values in `.env`, in place of any old ones.
2. With the old containers still running, give Postgres the same `DB_PASSWORD`. It asks for
   the password twice, and some terminals show it as you type.

   ```bash
   docker compose exec postgres psql -U postgres -c "\password postgres"
   podman exec -it wiremind-postgres-1 psql -U postgres -c "\password postgres"    # Podman
   ```

3. If you have used Grafana, change its password too:

   ```bash
   docker compose exec grafana grafana cli admin reset-admin-password <GRAFANA_PASSWORD>
   ```

4. Rebuild and recreate the containers. Stored evidence is kept.

   ```bash
   docker compose up -d --build
   curl http://localhost:8765/health    # postgres and redis must be "up"
   ```

Don't skip the check in step 4. If the database refuses the password, the API and the worker
still start and take jobs, but nothing reaches the database. `/health` then shows
`postgres: not_initialized`. Do step 2 and restart `forensics` and `worker`.

Redis has no stored password, so it uses the new one as soon as it is recreated. Outside
containers, set `DB_PASSWORD` and `REDIS_PASSWORD` in the shell that runs `forensics`.

### Folders for queued jobs

A job sent to `POST /api/v1/jobs` may read captures from `data` and write to `output`.
Anything else gets `400`, also when `..` or a link leads out of the folder. The worker checks
again, because a job can also be put in Redis directly, and marks such a job as failed.

To allow more folders, mount them in both `forensics` and `worker`, then list them in `.env`
as the containers see them, separated by commas:

```bash
JOB_INPUT_DIRS=/root/data,/captures    # replaces the default, so keep /root/data in the list
JOB_OUTPUT_DIRS=/cases                 # besides the output folder
```

`forensics parse` can use any path, because you run it yourself on your own files. With
`--async` the worker reads the file, so the same folders apply.

### API keys

A key says who is calling and what they may do. Keys are optional for now: a request
without one works as before, but a key that is sent always counts.

```bash
# In containers, replace ./forensics with one of these:
#   docker compose exec forensics ./wiremind
#   podman exec -it wiremind-forensics-1 ./wiremind
./forensics keys create --name sam --allow read,write,unmask
./forensics keys create --name claude --allow masked --expires 30d
./forensics keys list
./forensics keys revoke sam
```

| Permission | Allows |
|---|---|
| `masked` | Evidence with tokens in place of addresses and names, and MCP |
| `read` | Raw evidence, jobs, and findings |
| `write` | Submitting captures, saving findings, and delivery decisions |
| `admin` | Changing threat lists and settings, and live capture |
| `unmask` | Looking up a masked token |

- None includes another. Give an AI client `masked` and nothing else.
- The key is shown once. If it is lost, revoke it and create another.
- Keys stop working after 90 days unless you pass `--expires`.
- Send it as a header:

```bash
curl -H "Authorization: Bearer $KEY" http://localhost:8765/api/v1/jobs
```

The agents and `forensics mcp` read their key from `WIREMIND_API_KEY`. The agents need
`read,write`. For containers, put it in `.env`.

To refuse requests without a key, set `API_KEYS_REQUIRED=true` in `.env` and recreate the
`forensics` container. The UI then asks for a key. `read` is enough for its pages, and a new
tab asks again. A UI image built before 2026-12-24 can't send one, so rebuild it first. These stay
open: `/metrics`, `/docs`, `/openapi.yaml`, and `/health`, which then shows only `status`.

The log line of each request has `key_name` and `key_id`, never the key.

### Which websites can use the API

A web page open in your browser can send requests to your own machine. The API
answers `403` unless the page is the Wiremind UI, on port 3001 (Docker) or 5173
(development). Command line tools are not affected.

To serve the UI from another address, list every address you need. The variable
replaces the list in `config/config.yaml`:

```bash
CORS_ALLOWED_ORIGINS=http://localhost:3001,http://localhost:5174
```

`*` turns the check off and lets any website read your evidence.

### Port 5432 is already in use

Another project's Postgres may hold port 5432. Give Wiremind's a different port on your
machine by adding a line to `.env`:

```bash
POSTGRES_HOST_PORT=5433
```

This changes only how you reach it from your machine, for example with `psql`. The
containers still use 5432 between themselves. The address stays `127.0.0.1`.

### Use Podman instead of Docker

Run the commands in this guide with `podman` in place of `docker`, from the project
folder. In a WSL shell that uses Podman for Windows, type `podman.exe`.

```bash
podman compose up -d --build postgres redis forensics worker wiremind-ui
```

`podman compose` needs a Compose program installed, such as Docker Compose.

- Start with the five services above. Other projects in the same Podman machine share its
  ports and memory. The full stack also needs 3000, 3100, 5678, and 8080.
- Expect `cadvisor` not to start. It reads `/var/lib/docker`, which Podman does not have.
  You lose only the CPU and memory metrics per container.

- Without `jaeger`, the agents print trace errors such as "Failed to resolve 'jaeger'".
  They still finish and save their findings.
- `podman compose exec` did not pass on the terminal, and `unmask` needs one. Use
  `podman exec -it` with the container name:

```bash
podman exec -it wiremind-forensics-1 ./wiremind unmask --job <job_id> <token>
```

Tested on 2026-12-24 with rootless Podman 5.8.3 and Docker Compose 5.2.0 on Windows, called
from WSL. The five services and the `agents` container ran the 2024 exercise capture from
start to finish. The other services, and the UI in a browser, were not tested.

## 4a. Managing individual services

You rarely need to restart the full stack. Target only what changed:

```bash
# Start only the core services (skip observability)
docker compose up forensics worker postgres redis

# Rebuild and restart a single service
docker compose build forensics && docker compose up -d forensics
docker compose build agents   && docker compose up -d agents

# Restart without rebuilding (picks up new .env values)
docker compose restart forensics
docker compose restart worker

# Bring up a service that was not started yet
docker compose up -d chromadb

# Scale the worker (run 2 worker replicas)
docker compose up -d --scale worker=2
```

**After code changes to the Go service or Python agents**, always `build` first — `restart` alone does not recompile.

---

## 5. Run an end-to-end analysis

### Option A — Parse a PCAP directly inside the container

```bash
# Exec into the forensics container and parse
docker compose exec forensics ./wiremind parse \
  --input file \
  --file /root/data/2024-07-30-traffic-analysis-exercise.pcap \
  --output /root/output
```

Results are written to `./output/` and persisted to Postgres. The API server is already running — query it immediately after.

### Option B — Async via Redis job queue (mirrors production flow)

```bash
# Submit a job through the API
curl -X POST http://localhost:8765/api/v1/jobs \
  -H "Content-Type: application/json" \
  -d '{"input_path": "/root/data/2024-07-30-traffic-analysis-exercise.pcap", "output_path": "/root/output"}'

# Response: {"job_id":"<uuid>","status":"pending"}

# Watch the job status (poll or stream)
JOB_ID=<uuid>
curl http://localhost:8765/api/v1/jobs/$JOB_ID

# Or stream SSE progress
curl -N http://localhost:8765/api/v1/jobs/$JOB_ID/stream
# Emits the current raw Job JSON snapshot immediately, then data-only SSE frames every polling interval.
```

The `worker` container picks up the job and processes it automatically.

---

## 6. Query the results

```bash
# Flows (with filters)
curl "http://localhost:8765/api/v1/flows?limit=20&protocol=TCP"
curl "http://localhost:8765/api/v1/flows?src_ip=192.168.1.1"

# Protocol-specific events
curl http://localhost:8765/api/v1/dns
curl http://localhost:8765/api/v1/tls
curl http://localhost:8765/api/v1/http
curl http://localhost:8765/api/v1/icmp

# One capture only (works on every evidence endpoint)
curl "http://localhost:8765/api/v1/flows?job_id=<job_id>"

# Flows tied to known-bad IPs or domains, or beaconing, with threat_reasons
curl "http://localhost:8765/api/v1/threats?job_id=<job_id>"

# Summary stats
curl "http://localhost:8765/api/v1/stats?job_id=<job_id>"

# Prometheus metrics
curl http://localhost:8765/metrics
```

---

## 7. Run the AI agents

The `agents` container runs automatically on `docker compose up` and connects to the Go API. To run manually or re-trigger:

```bash
docker compose run --rm agents python -m wiremind.main --job-id <job_id>
curl http://localhost:8765/api/v1/jobs/<job_id>/findings
```

Results are stored only with `--job-id`. The run that `docker compose up` starts
covers all jobs and only logs what it finds. The container then exits, so use
`docker compose run`, not `exec`.

Or from your local machine (with Python env set up):

```bash
cd python
pip install poetry && poetry install
python -m wiremind.main --url http://localhost:8765 --job-id <job_id>
```

The orchestrator dispatches to DNS, TLS, HTTP, Lateral Movement, and Beaconing specialists, then produces a correlated report.

### Ask Claude about a job

`forensics mcp` serves masked, read-only evidence to an MCP client. The client starts it,
so it is not a Compose service. Setup and limits are in [MCP_SERVER.md](MCP_SERVER.md).

To see what a masked token stands for, use your own terminal:

```bash
docker compose exec forensics ./wiremind unmask --job <job_id> ip-private-12928bea6ece
```

Each lookup is recorded:

```bash
docker compose exec postgres psql -U postgres -d wiremind -c "SELECT created_at, job_id, token FROM token_lookups ORDER BY id DESC LIMIT 20"
```

### AI Budget And Quality Observability

O5 adds local deterministic AI observability scaffolding. The canonical cost
design remains [AI_COSTING.md](AI_COSTING.md), and future live provider work must
still use fake providers and failing tests before networked model wiring.

Implemented local behavior:

- Specialist findings are normalized with `run_id`, `trace_id`, `finding_id`,
  raw confidence, optional calibrated confidence, evidence refs, MITRE refs,
  tool trace summary, and critique status.
- Agent traces record ordered `reason`, `tool_call`, `observation`, `decision`,
  `finding_emitted`, `error`, and `budget_exhausted` events with redaction.
- Tool calls record allow/deny decisions, argument validation failures, latency,
  result size, API error class, and nested-shape warnings.
- The local budget ledger can reserve estimated spend, reconcile actual spend,
  fail closed on over-budget or unknown-pricing fake-provider calls, and emit
  `budget_available`, `reserved`, `reconciled`, `budget_exhausted`,
  `unknown_pricing`, and `incomplete_usage` events.
- Cost records include provider, model, purpose, prompt tokens, completion
  tokens, cached tokens, estimated cost, actual cost, pricing version, budget
  remaining, skipped-call reason, fallback reason, retry count, terminal
  provider, quality delta, and cost delta without raw prompts or packet
  evidence.
- Local eval helpers cover finding precision/recall, severity correctness,
  evidence completeness, MITRE mapping correctness, duplicate rate,
  false-positive suppression impact, RAG recall@k/MRR/empty-store behavior, and
  confidence calibration Brier score/ECE.

Reserved future configuration names:

```bash
WIREMIND_AI_PRICING_FILE=config/ai_pricing.yaml
WIREMIND_AI_MAX_TOKENS_PER_CALL=8000
WIREMIND_AI_MAX_TOKENS_PER_RUN=50000
WIREMIND_AI_MAX_ESTIMATED_COST_PER_RUN=5.00
WIREMIND_AI_UNKNOWN_PRICE_POLICY=deny
```

These variables are still reserved planning names; O5 implements the Python
ledger and telemetry records, not env/config loading or live provider routing.

---

## 8. Observability UIs

Detailed observability hardening tasks, smoke expectations, and future prompts
live in [OBSERVABILITY_ROADMAP.md](OBSERVABILITY_ROADMAP.md).

| UI | URL | Credentials |
|---|---|---|
| **Swagger UI (API docs)** | http://localhost:8765/docs | — |
| **OpenAPI spec (raw YAML)** | http://localhost:8765/openapi.yaml | — |
| Grafana | http://localhost:3000 | `admin` and your `GRAFANA_PASSWORD` |
| Jaeger tracing (v2) | http://localhost:16686 | — |
| Pyroscope profiling | http://localhost:4040 | — |
| Prometheus | http://localhost:9091 | — |
| cAdvisor container metrics | http://localhost:8080 | — |
| ChromaDB | http://localhost:8000 | — |
| n8n workflows | http://localhost:5678 | — |
| Loki (raw) | http://localhost:3100 | — |

Grafana, Prometheus alert rules, and the first SLO document are source-controlled
by O2. O3 standardizes API/worker JSON logs, request/trace correlation, Docker
stdout Promtail ingestion config, redaction, and fake-transport-tested Sentry
capture for API panics and worker failures. O4 adds OpenTelemetry spans exported
to Jaeger for the Go API/queue/worker path and Python agent runtime. O7 adds the
backend n8n delivery/HITL observability contract; delivery trace handoff still
requires a running n8n workflow to emit or forward trace context.

**Check the API docs are live:**

```bash
curl -s http://localhost:8765/openapi.yaml | head -5
# Expected:
# openapi: 3.0.3
# info:
#   title: Wiremind API
```

Open http://localhost:8765/docs in a browser to explore and test all endpoints interactively via Swagger UI.

### Observability Smoke Commands

Use these after `docker compose up --build` or when validating observability work:

```bash
# API health and metrics
curl -i http://localhost:8765/health
curl -s http://localhost:8765/metrics

# O1 health expectations after full compose startup:
# /health status is "up"; postgres and redis are "up"; active_worker_count >= 1;
# stale_worker_count is 0; queue_depth, in_flight_jobs, retry_count,
# dead_letter_count, oldest_queued_job_age_seconds, and disk_free_bytes are
# present. If a dependency is unavailable, status is degraded or down and errors
# identifies the component.
# /metrics includes:
# - wiremind_api_requests_total and wiremind_api_request_duration_seconds
# - wiremind_jobs_lifecycle_total
# - wiremind_parser_packets_total, wiremind_parser_bytes_total, wiremind_parser_flows_total
# - wiremind_parser_protocol_packets_total and wiremind_parser_protocol_events_total
# - wiremind_parser_duration_seconds and wiremind_enrichment_duration_seconds
# - wiremind_queue_depth, wiremind_queue_in_flight_jobs, wiremind_queue_retry_count,
#   wiremind_queue_dead_letter_count, wiremind_queue_active_workers,
#   wiremind_queue_stale_workers, and wiremind_queue_oldest_job_age_seconds
# - wiremind_dependency_latency_seconds and wiremind_dependency_errors_total
# - wiremind_threatintel_cache_events_total
# - wiremind_sse_streams_active, wiremind_sse_stream_duration_seconds,
#   wiremind_sse_events_total, wiremind_sse_disconnects_total, and
#   wiremind_sse_errors_total
# - wiremind_delivery_attempts_total, wiremind_delivery_failures_total,
#   wiremind_delivery_duration_seconds, wiremind_delivery_hitl_pending, and
#   wiremind_delivery_hitl_decisions_total

# The worker's own metrics. After a queued job, the parser and enrichment numbers and
# wiremind_jobs_lifecycle_total{event="completed"} are here, not on the API's page.
docker compose exec worker wget -qO- http://127.0.0.1:8766/metrics | grep -E 'wiremind_(parser_packets|jobs_lifecycle)_total'

# Prometheus scrape targets: wiremind-api, wiremind-worker (one per worker), cadvisor
curl -s http://localhost:9091/api/v1/targets

# Prometheus rules and alerts
curl -s http://localhost:9091/api/v1/rules
curl -s http://localhost:9091/api/v1/alerts

# Prometheus config/rule validation from inside the running container
docker compose exec prometheus promtool check config /etc/prometheus/prometheus.yml
docker compose exec prometheus promtool check rules /etc/prometheus/rules/wiremind-alerts.yml

# Grafana datasource and dashboard provisioning. curl asks for the password.
curl -s -u admin http://localhost:3000/api/datasources/name/Prometheus
curl -s -u admin http://localhost:3000/api/datasources/name/Loki
curl -s -u admin http://localhost:3000/api/datasources/name/Pyroscope
curl -s -u admin "http://localhost:3000/api/search?type=dash-db"

# cAdvisor container resource metrics
curl -s http://localhost:8080/metrics | grep -E 'container_(cpu_usage_seconds_total|memory_working_set_bytes)' | head

# Loki labels/log indexing
curl -s http://localhost:3100/loki/api/v1/labels
curl -G -s http://localhost:3100/loki/api/v1/query \
  --data-urlencode 'query={service=~"forensics|worker|agents"}'
curl -G -s http://localhost:3100/loki/api/v1/query \
  --data-urlencode 'query={service=~"forensics|worker"} |= "request_id"'
# Expected after the services have emitted logs: labels include service,
# container, stream, and compose_project; queries return Docker stdout logs.

# Recent service logs
docker compose logs --tail=100 forensics worker promtail

# Jaeger tracing
# Submit a job, wait for the worker to claim it, then query Jaeger services.
curl -X POST http://localhost:8765/api/v1/jobs \
  -H "Content-Type: application/json" \
  -d '{"input_path": "/root/data/sample.pcap", "output_path": "/root/output"}'
curl -s "http://localhost:16686/api/services"
# Expected after trace export: services include wiremind-forensics,
# wiremind-worker, and wiremind-agents when those containers have emitted spans.
# Useful span names include submit_job, redis_publish, worker_consume, parse,
# enrich, output_write, postgres_persist, job_complete, orchestrator_run,
# specialist_agent, tool_call, rag_lookup, and report_generation.

# Sentry live-capture placeholder
# API panic and worker failure capture are verified by fake-transport unit tests.
# Do not trigger live Sentry tests until SENTRY_ENABLED=true, SENTRY_DSN is set
# for the target environment, and an operator has approved sending a test event.

# Pyroscope baseline
curl -s http://localhost:4040/ | head
# Expected: Pyroscope UI responds. Continuous profile ingestion remains future
# work; use the gated pprof commands below for live Go profile collection.

# O7 delivery/HITL dry-run contract. Replace <job_id> with a completed or failed
# parse job ID from GET /api/v1/jobs. These calls do not need live Slack, email,
# Jira, S3, or Confluence credentials.
curl -X PATCH http://localhost:8765/api/v1/jobs/<job_id>/delivery \
  -H "Content-Type: application/json" \
  -d '{
    "status": "pending_hitl",
    "workflow_run_id": "n8n-dry-run-1",
    "retry_count": 0,
    "artifact_paths": ["/root/output/<job_id>/report.md", "/root/output/<job_id>/findings.json"]
  }'
curl -X POST http://localhost:8765/api/v1/jobs/<job_id>/delivery/attempts \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "slack",
    "status": "dry_run",
    "workflow_run_id": "n8n-dry-run-1",
    "artifact_path": "/root/output/<job_id>/report.md",
    "duration_ms": 25
  }'
curl -s http://localhost:8765/api/v1/jobs/<job_id>/delivery
curl -s http://localhost:8765/metrics | grep -E 'wiremind_delivery_(attempts_total|hitl_pending|hitl_decisions_total|failures_total)'

# Compose config sanity
docker compose config

# O5 Python AI observability tests
cd python
python -m pytest tests/test_ai_observability.py tests/test_specialists.py tests/test_e2e.py -v
python -m pytest tests/ -v
```

O8 expected Prometheus alert names from
`deploy/prometheus/rules/wiremind-alerts.yml`:

- `WiremindAPIDown`
- `WiremindHighAPIErrorRate`
- `WiremindHighAPILatency`
- `WiremindDependencyDegraded`
- `WiremindNoActiveWorkers`
- `WiremindQueueBacklogOld`
- `WiremindDeadLetterJobsPresent`
- `WiremindSSEErrors`
- `WiremindAuthFailureSpike`
- `WiremindRateLimitSpike`
- `WiremindAIBudgetExhaustionSpike`
- `WiremindDeliveryFailures`

`WiremindAuthFailureSpike` counts requests refused because of their API key. The
rate-limit and provider budget alerts use reserved metric names. They load in
Prometheus but cannot fire until rate limiting and a Prometheus export for the O5
Python cost records exist.

The API checks Postgres, Redis, the queue, and the workers every 15 seconds and updates
their numbers, whether or not anyone calls `/health`. A stopped worker counts as active for
up to 30 seconds after its last heartbeat, so `WiremindNoActiveWorkers` fires about four
minutes after the last worker stops.

O2/O6/O7 dashboards are provisioned into the Grafana `Wiremind` folder with
these expected panels:

| Dashboard | Expected panels |
|---|---|
| Wiremind API | Request Rate, p95 Latency, 5xx Error Rate |
| Wiremind Jobs And Workers | Job Lifecycle Events, Queue Depth, Worker Heartbeats, Oldest Queued Job Age |
| Wiremind Parser And Enrichment | Packet Throughput, Flow Throughput, Parser Duration p95, Enrichment Duration p95 |
| Wiremind Dependencies | Dependency Latency p95, Dependency Errors, Threat Intel Cache |
| Wiremind AI Agents | Agent Findings, Agent Run Latency, Budget Exhaustion |
| Wiremind Delivery | Delivery Attempts, Delivery Latency, Pending HITL Decisions, Delivery Failures, HITL Decisions |
| Wiremind Logs | Forensics Errors, Worker Job Logs |
| Wiremind Resource Visibility | Container CPU By Service, Container Memory By Service, Parser Cost p95, Enrichment Cost p95, Worker Job Events |

Initial SLO targets live in [OBSERVABILITY_SLOS.md](OBSERVABILITY_SLOS.md).

Expected observability hardening over time:

- `/health` now exposes O1 component health for Postgres, Redis, workers, queue depth, disk, and aggregate `up|degraded|down` status. Future health work should extend this contract rather than replacing it.
- `/metrics` now includes job, queue, worker, parser, enrichment, dependency, threat-intel cache, SSE, and O7 delivery metrics without high-cardinality labels such as `job_id`, workflow run IDs, artifact paths, or recipients. O5 AI cost metrics currently exist as low-cardinality Python in-process records; Prometheus/Grafana AI cost panels remain future integration work.
- `/api/v1/jobs/{id}/stream` emits the current raw `Job` snapshot immediately and continues with data-only SSE frames; typed progress event names and percent-complete fields are future telemetry work.
- Go API and worker logs are JSON records with `request_id`, `trace_id`, `job_id`, `worker_id`, route, method, status, latency, stage, packet/flow counts, and error class where those fields apply. Python `structlog` has compatible redaction, agent `run_id`, finding, provider/model, budget, and tool context fields.
- Loki/Promtail uses Docker stdout discovery through `/var/run/docker.sock` for the `forensics`, `worker`, and `agents` services. The mounted `./logs` directory is not the canonical Loki ingestion path.
- Jaeger should show O4 job traces across API, queue, worker, parser, enrichment, persistence, and Python agents when `OTEL_ENABLED=true`; n8n delivery trace handoff remains future workflow-runtime work now that O7 backend delivery state exists.
- O6 adds a gated Go pprof endpoint for `forensics serve`, an optional worker
  profiling listener, cAdvisor container CPU/memory metrics, Pyroscope service
  and Grafana datasource provisioning, and the Wiremind Resource Visibility
  dashboard. Python agent profiling remains a manual runtime operation until a
  Python profiling agent is selected.
- Grafana dashboards, datasource provisioning, and Prometheus alert rules are source-controlled; production readiness still requires running the O8 smoke commands and failure drills in the target environment.
- API panic and worker failure Sentry capture are covered by fake-transport tests. Live Sentry delivery still requires `SENTRY_ENABLED=true` and `SENTRY_DSN`; O5 adds AI Sentry context helpers for run, job, agent, trace, provider, budget state, tool name, and redacted evidence count.
- O7 delivery state is separate from parse job state. Use `DeliveryState.status=rejected` for analyst rejection; do not add `analyst_rejected` to `Job.status`. Delivery API logs include `job_id`, `workflow_run_id`, channel, status, stage, and error class, while Prometheus labels stay low-cardinality.

### Safe Go Profiling

Profiling is disabled by default. Enable it only for local or production-like
diagnosis windows, keep the worker listener bound to loopback, and set
`PROFILING_ADMIN_TOKEN` before exposing the API beyond localhost.

For `forensics serve`, pprof is mounted on the main API server when
`PROFILING_ENABLED=true`:

```bash
PROFILING_ENABLED=true PROFILING_ADMIN_TOKEN=profile-secret docker compose up -d --build forensics

# Localhost access succeeds without a token.
curl -s http://localhost:8765/debug/pprof/goroutine?debug=1 | head

# Remote or proxied access must send the internal profiling token.
curl -H "X-Profiling-Token: profile-secret" \
  http://localhost:8765/debug/pprof/profile?seconds=30 \
  --output /tmp/wiremind-api.cpu.pprof
```

For `forensics worker`, profiling runs on a separate loopback listener inside
the worker container:

```bash
PROFILING_ENABLED=true PROFILING_LISTEN_ADDR=127.0.0.1:6060 docker compose up -d --build worker
docker compose exec worker wget -qO- \
  http://127.0.0.1:6060/debug/pprof/goroutine?debug=1 | head
```

Use the Grafana Wiremind Resource Visibility dashboard for container CPU/memory,
parser p95 duration, enrichment p95 duration, and worker lifecycle events. The
Pyroscope service and datasource are provisioned as the profiling backend
baseline; continuous profile ingestion still requires a future Go/Python agent
integration. LLM token and spend panels are deferred until O5 Python cost
records are exported as Prometheus metrics.

### O8 Failure Drills

Use these commands when an observability smoke check fails or when rehearsing an
operator response. Most drills are diagnosis-first and use local Docker Compose
service names. Do not keep services stopped after a drill.

```bash
# API down or high latency/error rate
curl -i http://localhost:8765/health
docker compose ps
docker compose logs --tail=200 forensics
curl -s http://localhost:9091/api/v1/alerts | grep -E 'WiremindAPIDown|WiremindHighAPI(ErrorRate|Latency)'

# Dependency degraded
curl -s http://localhost:8765/health
docker compose logs --tail=200 forensics worker redis postgres

# DB down drill
docker compose stop postgres
curl -s http://localhost:8765/health
curl -s http://localhost:9091/api/v1/alerts | grep WiremindDependencyDegraded
docker compose start postgres

# Redis down drill
docker compose stop redis
curl -s http://localhost:8765/health
curl -s http://localhost:9091/api/v1/alerts | grep WiremindDependencyDegraded
docker compose start redis

# No active workers drill. /health shows it after about 30 seconds. The alert is pending
# at first and fires after about four minutes.
docker compose stop worker
curl -s http://localhost:8765/health
curl -s http://localhost:9091/api/v1/alerts | grep WiremindNoActiveWorkers
docker compose start worker

# Queue backlog drill
docker compose ps worker
docker compose logs --tail=200 worker
docker compose exec redis redis-cli LLEN wiremind:jobs
docker compose exec redis redis-cli --scan --pattern 'wiremind:workers:*'
curl -s http://localhost:9091/api/v1/query \
  --data-urlencode 'query=wiremind_queue_oldest_job_age_seconds'
curl -s http://localhost:9091/api/v1/alerts | grep WiremindQueueBacklogOld

# Dead-letter growth drill
docker compose exec redis redis-cli LLEN wiremind:jobs:dead
docker compose logs --tail=200 worker
curl -s http://localhost:9091/api/v1/query \
  --data-urlencode 'query=wiremind_queue_dead_letter_count'
curl -s http://localhost:9091/api/v1/alerts | grep WiremindDeadLetterJobsPresent

# SSE disconnect and error drill
docker compose logs --tail=200 forensics
curl -N http://localhost:8765/api/v1/jobs/<job_id>/stream
curl -s http://localhost:8765/metrics | grep -E 'wiremind_sse_(disconnects_total|errors_total)'
curl -s http://localhost:9091/api/v1/alerts | grep WiremindSSEErrors

# Auth failure spike
# More than 20 refused requests in 5 minutes set off the alert.
for i in $(seq 25); do curl -s -o /dev/null -H 'Authorization: Bearer wrong' http://localhost:8765/api/v1/jobs; done
curl -s http://localhost:8765/metrics | grep wiremind_auth_failures_total
curl -s http://localhost:9091/api/v1/alerts | grep WiremindAuthFailureSpike

# Rate-limit spike placeholder
# Phase 9A rate limiting is not implemented yet. The alert rule is loaded
# against the reserved wiremind_rate_limited_requests_total metric and cannot
# fire from live traffic.
curl -s http://localhost:9091/api/v1/rules | grep WiremindRateLimitSpike
# After rate limiting lands, generate requests until 429 with Retry-After
# appears, then verify allowed/limited request metrics and alerts.

# Delivery failure, missing artifact, rejected HITL, or connector retry
curl -s http://localhost:8765/api/v1/jobs/<job_id>/delivery
docker compose logs --tail=200 forensics n8n
curl -s http://localhost:8765/metrics | grep -E 'wiremind_delivery_(failures_total|hitl_pending|hitl_decisions_total|attempts_total)'
curl -X PATCH http://localhost:8765/api/v1/jobs/<job_id>/delivery \
  -H "Content-Type: application/json" \
  -d '{"status":"rejected","workflow_run_id":"n8n-drill","last_error":"missing_artifact"}'
curl -X POST http://localhost:8765/api/v1/jobs/<job_id>/delivery/attempts \
  -H "Content-Type: application/json" \
  -d '{"channel":"email","status":"retry_scheduled","workflow_run_id":"n8n-drill","error":"rate_limited","duration_ms":100}'
curl -s http://localhost:9091/api/v1/alerts | grep WiremindDeliveryFailures

# Provider budget exhaustion placeholder
# O5 records local Python budget_exhausted events, but provider runtime config
# and Prometheus-exported AI cost metrics are not implemented yet. The alert
# rule is loaded against the reserved wiremind_ai_budget_exhausted_total metric.
curl -s http://localhost:9091/api/v1/rules | grep WiremindAIBudgetExhaustionSpike
# Until runtime export exists, use local pytest coverage as the executable check:
cd python
python -m pytest tests/test_ai_observability.py -v
```

Known local smoke blockers and boundaries:

- `go test ./...` can fail before tests start when local `libpcap` headers are
  absent; install `libpcap-dev` or use package-level tests that avoid live capture.
- Live Sentry test capture needs target-environment `SENTRY_ENABLED=true` and
  `SENTRY_DSN`. Unit tests use fake transports and should not call Sentry.
- Provider budget exhaustion has a documented operations path, but executable
  runtime drills require future provider config and Prometheus-exported cost
  metrics from [AI_COSTING.md](AI_COSTING.md#phase-c3---cost-observability).
- The rate-limit smoke drill is a placeholder until Phase 9A implements that
  feature and its metric.
- Pyroscope is provisioned as a UI/datasource baseline; continuous profile
  ingestion remains future work.

---

## 9. Local development (no Docker)

For future code changes, use the strict test-first workflow in
[TDD_RULES.md](TDD_RULES.md) before making implementation edits. For the
complete command matrix and known local blockers, see [TESTING.md](TESTING.md).

### Go only

```bash
# Build
go build -o wiremind ./cmd/forensics/

# Start the API server only (no PCAP needed)
./wiremind serve --config config/config.yaml

# Parse a PCAP and persist results (DB must be running, DB_ENABLED=true and DB_PASSWORD set)
./wiremind parse \
  --input file \
  --file data/2024-07-30-traffic-analysis-exercise.pcap \
  --output ./output \
  --config config/config.yaml

# Run Go tests
go test ./...
```

### Regenerate typed Go code from the OpenAPI spec (oapi-codegen)

The spec at `docs/openapi.yaml` is the source of truth. `oapi-codegen` can generate
typed Go structs and a `net/http` server interface from it:

```bash
# Install (one-time)
go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest

# Generate — writes internal/api/generated.go
oapi-codegen -config oapi-codegen.yaml docs/openapi.yaml
```

Config lives in `oapi-codegen.yaml` at the project root. It generates:
- Go structs for every schema component (`types`)
- A `StrictServer` net/http interface matching every route (`server`)
- The spec embedded in the binary (`spec`)

> **Note:** The generated file is not committed. Run the command above whenever
> the spec changes and you want up-to-date typed interfaces.

### Python only

```bash
cd python
poetry install
python -m wiremind.main --url http://localhost:8765

# Run Python tests
python -m pytest tests/ -v
```

---

## 9a. Upgrade an existing database

The tables update themselves the first time the new `forensics` or `worker` starts.
For the 2026-12-24 release:

1. Back up first. Going back to the older version has not been tested.

   ```bash
   docker compose exec postgres pg_dump -U postgres wiremind > wiremind-backup.sql
   ```

2. Rebuild and restart, because old and new versions should not share a database:

   ```bash
   docker compose down
   docker compose up --build
   ```

What changes:

- Every evidence table gains `job_id`. Evidence already stored keeps an empty one, so
  `?job_id=` doesn't return it. Parse a capture again to give it a job.
- `flow_id` is unique within a job instead of across the whole database.
- `analysis_runs` and `masking_keys` are new.

The backup contains raw evidence and the masking key. Store it as carefully as the
captures themselves.

## 10. Tear down

```bash
# Stop all containers (keep volumes)
docker compose down

# Stop and wipe all data volumes (full reset)
docker compose down -v
```

---

## 11. Log checking

### All services at once
```bash
docker compose logs -f
```

### Single service (follow)
```bash
docker compose logs -f forensics
docker compose logs -f worker
docker compose logs -f agents
docker compose logs -f postgres
```

### Last N lines
```bash
docker compose logs --tail=50 forensics
docker compose logs --tail=100 worker
```

### Show timestamps on every line
```bash
docker compose logs -f --timestamps forensics
# Output: 2024-07-30T12:34:56.789Z | {"level":"INFO","msg":"api server starting","addr":"0.0.0.0:8765"}
```

### Only logs from the last N minutes / since a point in time
```bash
docker compose logs --since 10m forensics       # last 10 minutes
docker compose logs --since 1h worker           # last hour
docker compose logs --since "2024-07-30T12:00" forensics  # since a timestamp
```

### Save logs to a file for offline review
```bash
docker compose logs --no-color forensics > forensics.log
docker compose logs --no-color > all-services.log
```

### Check running container status and health
```bash
docker compose ps          # shows State, Ports, and health status
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

### Resource usage (CPU / memory per container)
```bash
docker stats               # live dashboard, Ctrl+C to exit
docker stats --no-stream   # single snapshot
```

### Open an interactive shell inside a container
```bash
docker compose exec forensics sh   # Go API / worker container (Alpine)
docker compose run --rm agents bash # Python agents container (it exits after each run)
docker compose exec postgres bash  # Postgres

# Useful once inside forensics:
ls /root/data/      # verify PCAP and mmdb files are mounted
ls /root/output/    # check parsed JSON output
ls /root/logs/      # optional mounted scratch path; canonical O3 logs are Docker stdout
cat /root/config/config.yaml  # inspect the active config
```

### Inspect optional mounted ./logs volume
```bash
# The forensics and worker services mount ./logs/ for local artifacts, but O3
# log shipping uses Docker stdout. Do not rely on wiremind.log unless a future
# file-logging task explicitly adds it.
ls ./logs/
```

### Key things to look for

**forensics startup — healthy:**
```json
{"level":"INFO","msg":"geoip city db opened","path":"GeoLite2-City.mmdb"}
{"level":"INFO","msg":"ioc blocklist loaded","source":"feodo-tracker","type":"ip","count":5}
{"level":"INFO","msg":"ioc blocklist loaded","source":"abuse.ch","type":"domain","count":69849}
{"level":"INFO","msg":"api server starting","addr":"0.0.0.0:8765"}
```

**forensics startup — postgres connected:**
```
# No WARN about "failed to connect to postgres"
```
```bash
curl http://localhost:8765/health
# status is "up"; postgres and redis are "up"; active_worker_count is at least 1
```

**worker — ready for jobs:**
```json
{"level":"INFO","msg":"worker started, waiting for jobs...","worker_id":"<worker-id>"}
```

**worker — job picked up and completed:**
```json
{"level":"INFO","msg":"processing job","job_id":"<uuid>","request_id":"<request-id>","trace_id":"<trace-id>","worker_id":"<worker-id>","stage":"claimed","file":"capture.pcap"}
{"level":"INFO","msg":"job completed","job_id":"<uuid>","request_id":"<request-id>","trace_id":"<trace-id>","worker_id":"<worker-id>","stage":"completed","packet_count":12345,"flow_count":194}
```

**API — correlated request log:**
```json
{"level":"INFO","msg":"http_request","request_id":"<request-id>","trace_id":"<trace-id>","method":"POST","route":"POST /api/v1/jobs","status":200,"latency_ms":12.3,"stage":"api"}
```

**agents — analysis running and producing findings:**
```json
{"api_url": "http://forensics:8765", "event": "starting_ai_analysis", "level": "info"}
{"findings_count": 17, "event": "analysis_complete", "level": "info"}
{"severity": "MEDIUM", "agent": "DNSAgent", "description": "Query resulted in NXDOMAIN: wpad...", "event": "finding_detected", "level": "info"}
{"severity": "CRITICAL", "agent": "TLSAgent", "description": "SNI matched threat intel: ...", "event": "finding_detected", "level": "info"}
```

> `findings_count: 0` with no errors means the specialist agents are reading wrong field names from the API response — see troubleshooting table.

### Filter logs by level
```bash
# Errors only across all services
docker compose logs | grep '"level":"ERROR"'

# Warnings and above
docker compose logs | grep -E '"level":"(WARN|ERROR)"'

# Specific job
docker compose logs worker | grep "<your-job-id>"
```

### Check Postgres migration ran correctly
```bash
docker compose exec postgres psql -U postgres -d wiremind -c "\dt"
# Should list: enriched_flows, flows, dns_events, tls_events, http_events, icmp_events, jobs, entities, ...
```

### Check Redis has jobs queued
```bash
docker compose exec redis redis-cli LLEN wiremind:jobs
# 0 = queue empty, N = jobs pending

docker compose exec redis redis-cli --scan --pattern 'wiremind:workers:*'
# Lists active or recently stale worker heartbeat keys used by /health
```

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `forensics` exits immediately | No config file found | Ensure `config/config.yaml` exists; it's copied into the image at build time |
| `agents` exits soon after startup | Normal: it runs once and stops. Exit code 1 means it could not read the API | Check `docker compose logs agents` for `analysis_failed`. No AI key is needed |
| `health` shows `postgres: not_initialized` or `redis: not_initialized` | Enabled dependency was not wired into the API process | Check `DB_ENABLED`, `REDIS_ENABLED`, compose service startup, and `docker compose logs --tail=100 forensics` |
| `health` shows `active_worker_count: 0` | Worker is not running or has not emitted a heartbeat yet | Run `docker compose up -d worker` and check `docker compose logs --tail=100 worker` |
| `health` shows `stale_worker_count > 0` | A worker stopped updating heartbeat metadata | Restart the worker and inspect worker logs for crashes or blocked job processing |
| Empty results from `/api/v1/flows` | No PCAP parsed yet | Run Step 5 first |
| GeoIP fields empty | `.mmdb` files not in `./data/` | Download and place them per Step 3a |
| IOC matches always 0 | Blocklist files missing | Download them per Step 3b |
| `docker ps` → `Failed to initialize` | Docker credential store broken in WSL | Run: `export DOCKER_CONFIG=/home/$USER/.docker-wsl && mkdir -p $DOCKER_CONFIG && echo '{}' > $DOCKER_CONFIG/config.json` then add the export to `~/.bashrc` |
| Port 9090 already allocated | Another service using Prometheus port | Prometheus is mapped to `9091` on host — use http://localhost:9091 |
| `relation "enriched_flows" does not exist` | Stale DB volume with wrong migration order | Run `docker compose down -v && docker compose up --build` |
| `agents` logs `findings_count: 0` with no error | Specialist agents using wrong JSON field paths | Already fixed in `specialists.py` — rebuild: `docker compose build agents && docker compose up -d agents` |
| `workers` log `duplicate key value violates unique constraint` | Concurrent AutoMigrate race between `forensics` and `worker` | Fixed via Postgres advisory lock in `AutoMigrate`; wipe volume if the old constraint is stuck: `docker compose down -v` |
| `unsupported Scan, storing driver.Value type string into type *net.IP` | pgx returns `inet` columns as strings, `net.IP` has no `sql.Scanner` | Fixed via custom `models.IPAddr` type and `gorm:"type:text"` columns |
| Only 1 row in `enriched_flows` after parsing | `FlowID` field not set in enrichment pipeline | Fixed in `internal/enrichment/pipeline.go` — wipe DB volume to re-parse |
| `forensics` healthy but `worker` crashes with FK constraint error | GORM created a backwards FK between `flows` and `enriched_flows` | Fixed via `DisableForeignKeyConstraintWhenMigrating: true`; wipe volume if schema is stuck |
| `ModuleNotFoundError: No module named 'sentry_sdk'` | Missing dependency in `python/pyproject.toml` | Fixed — rebuild agents image: `docker compose build agents` |
