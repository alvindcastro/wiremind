# Phase 9 — Security, Performance & Extended Delivery

Covers the remaining hardening work across three areas: **security & access control**,
**performance & reliability**, and **delivery automation (n8n)**. Phases 10–13 are
roadmap items for after the core system is production-hardened.

---

## Phase 9A — Security & Access Control

Goal: lock down the API so it is safe to expose beyond localhost.

This must be done before a second person uses a shared server, and before the MCP
server accepts HTTP (M6 in [MCP_ROADMAP.md](MCP_ROADMAP.md)). Turning masked tokens
back into real values needs its own permission here.

### Tasks

- [x] **CORS middleware** — configurable `allowed_origins` in `config.yaml` + `CORS_ALLOWED_ORIGINS` env var; handles OPTIONS preflight (`internal/api/server.go`). Since 2026-12-24, only the UI is allowed by default and other sites get `403`
- [ ] **JWT authentication** — Bearer token validation on all `/api/v1/*` endpoints
  - Issue tokens via `POST /api/v1/auth/token` (username + password)
  - Store hashed credentials in Postgres (`users` table)
  - Skip auth on `/health`, `/metrics`, `/openapi.yaml`, `/docs`
- [x] **API key support** — done 2026-12-24 for people and programs, sent as `Authorization: Bearer <key>`
  - Hashes stored in Postgres, with expiry and five permissions. See [RUNBOOK.md](RUNBOOK.md#api-keys)
  - Created with `forensics keys`. No endpoint creates keys, on purpose
  - Not required by default yet. See [M6_PLAN.md](M6_PLAN.md)
- [ ] **Rate limiting** — per-IP (or per-key) token-bucket limiter
  - Default: 60 req/min per IP, 300 req/min per API key
  - Return `429 Too Many Requests` with `Retry-After` header
- [x] **RBAC** — replaced by the permissions on each key
- [x] **Audit logging** — each request's log line has `key_name`, `key_id`, `method`, `route`, `status`, and `latency_ms`
- [ ] **Secret management (Vault)** — replace plaintext DB/API credentials in `.env` with Vault dynamic secrets. Since 2026-12-24 none are in the repository
  - Agent-based sidecar or `VAULT_ADDR` + `VAULT_TOKEN` env injection
  - Postgres dynamic credentials (short TTL leases)
  - VirusTotal / AbuseIPDB keys stored as Vault KV secrets

---

## Phase 9B — Performance & Reliability

Goal: eliminate fragile in-process state and ensure graceful degradation under load.

### Tasks

- [ ] **Redis-backed threat intel cache** — replace in-memory map with Redis KV
  - Key: `threatintel:{ip_or_domain}`, TTL: 24 h (from `cache_ttl_minutes`)
  - Survives restarts; shared across multiple worker replicas
- [ ] **Retry with exponential backoff** — wrap all VirusTotal / AbuseIPDB HTTP calls
  - Retry on 429, 5xx; respect `Retry-After` header
  - Max 3 attempts, base delay 1 s, jitter ±20 %
- [ ] **Worker horizontal scaling** — document and test running multiple `forensics worker` replicas
  - Redis consumer group semantics to avoid duplicate job processing
  - Health endpoint now reports active/stale worker counts and worker metadata through O1 heartbeats
  - O2 now exposes queue and worker gauges plus no-active-worker/backlog/dead-letter alerts; durable ack/retry/dead-letter transition semantics remain future worker reliability work.
- [ ] **Resource limits** — add Docker Compose `deploy.resources` limits for all services
  - Go forensics: 1 CPU / 512 MB, Go worker: 2 CPU / 1 GB
  - LLM token cap: configurable `max_tokens_per_run` in config
- [ ] **Automated data pruning** — background goroutine (or cron job) that:
  - Deletes PCAP files older than `retention_days` (default 30)
  - Purges Postgres rows beyond `max_findings_rows` (default 500 k)
  - Trims Redis job history older than 7 days
- [x] **Profiling and resource visibility baseline** — O6 adds disabled-by-default Go pprof gates, a separate worker profiling listener, a Pyroscope service/datasource baseline, and cAdvisor-backed CPU/memory dashboard panels.
  - Continuous push profiling via a Go/Python profiling agent remains future work.
  - Profile both `forensics serve` (API) and `forensics worker` with pprof during bounded diagnosis windows.
  - Observability details: [OBSERVABILITY_ROADMAP.md](OBSERVABILITY_ROADMAP.md#o6---profiling-and-resource-visibility)
- [x] **Smoke and failure-drill operations baseline** — O8 adds local Docker Compose smoke checks, dashboard/panel expectations, current alert names, and drills for DB down, Redis down, no workers, queue backlog, dead-letter growth, SSE disconnects/errors, delivery failures, auth/rate placeholders, and provider budget-exhaustion placeholders.
  - Runtime smoke commands: [RUNBOOK.md](RUNBOOK.md#observability-smoke-commands)
  - Failure drills: [RUNBOOK.md](RUNBOOK.md#o8-failure-drills)
  - Remaining executable gaps: Phase 9A auth/rate limiting, live Sentry credentials, provider runtime cost export, and continuous profile ingestion.

---

## Phase 9C — n8n Delivery Automation

Goal: close the loop from analysis completion → analyst notification → archival.

### Tasks

- [ ] **n8n Docker Compose service** — add persistent volume, re-enable service in `docker-compose.yaml`
- [ ] **Webhook trigger** — n8n HTTP trigger node receives `POST /webhook/pcap` with `input_path`; forwards to Go `POST /api/v1/jobs`
- [ ] **Job polling** — n8n polls `GET /api/v1/jobs/{id}` every 10 s until `status == completed`
  - Alternatively: Go calls n8n webhook on job completion (push model)
- [ ] **Slack notification** — on completion, send message to `#forensics-alerts` with:
  - Severity, top finding, affected hosts, link to full report
  - Approve / Reject buttons for HITL checkpoint
- [x] **HITL observability contract** — Go API records approval/rejection as separate delivery state via `PATCH /api/v1/jobs/{id}/delivery`; parse `Job.status` remains limited to `pending`, `processing`, `completed`, and `failed`.
- [ ] **HITL workflow gate** — n8n waits for analyst Slack response; on Approve → continue; on Reject → record `DeliveryState.status=rejected` through the delivery API.
- [ ] **Email delivery** — send PDF/Markdown report as attachment to configured recipients
- [ ] **Jira ticket creation** — create issue in configured project with findings summary and IOC list in description
- [ ] **S3 archival** — upload PCAP + `findings.json` + `report.md` to `s3://wiremind-archive/{job_id}/`
- [ ] **Confluence page** — publish full technical report as a Confluence page under the security space

Delivery observability details are tracked in [OBSERVABILITY_ROADMAP.md](OBSERVABILITY_ROADMAP.md#o7---delivery-and-workflow-observability). O8 adds delivery failure smoke and retry/HITL drills in [RUNBOOK.md](RUNBOOK.md#o8-failure-drills); source-controlled n8n workflows and live connector credentials remain future Phase 9C work.

---

## Phase 10 — Extended Input Sources

Goal: cover cloud and enterprise environments beyond local PCAP files.

### Tasks

- [ ] **SSH remote capture** (`internal/input/ssh.go`) — stream from `tcpdump -w -` on remote host
- [ ] **S3 batch source** (`internal/input/s3.go`) — range-read large PCAPs from S3 without full download
- [ ] **VPC Flow Logs adapter** (`internal/input/vpc_flow.go`) — AWS/GCP/Azure metadata-only flows
- [ ] **Zeek log ingestion** (`internal/input/zeek.go`) — parse `conn.log`, `dns.log`, `ssl.log`, `http.log`
- [ ] **Suricata EVE JSON** (`internal/input/suricata.go`) — alerts + flow metadata from existing sensors
- [ ] **AF_PACKET high-perf capture** (`internal/input/afpacket.go`) — Linux kernel bypass for >1 Gbps links
- [ ] **Kafka stream source** (`internal/input/kafka.go`) — consumer group, fan-out across workers
- [ ] **eBPF capture** — future; requires kernel headers and `cilium/ebpf` dependency

---

## Phase 11 — Frontend Dashboard

Goal: browser UI for submitting jobs, viewing findings, and managing IOCs.

> Full detail in [UI_PLAN_WS.md](UI_PLAN_WS.md).
> Separate repo: `wiremind-ui` (React 19 + Vite + TypeScript + Tailwind + shadcn/ui).
> API types generated from `docs/openapi.yaml` via `openapi-typescript`.

### Phase breakdown

| UI Phase | Goal | Status |
|---|---|---|
| U1 | Scaffold + CORS config + routing | ✅ Done |
| U2 | Core data tables (Flows, Threats, DNS, TLS, HTTP, ICMP) | ✅ Done, but DNS, TLS, and HTTP have [columns that stay empty](REPO_HOUSEKEEPING.md) |
| U3 | Job management + SSE live progress | ⬜ Next |
| U4 | Dashboard (stats cards, charts, recent jobs) | ⬜ Not started |
| U5 | Network graph (Cytoscape.js IP relationship explorer) | ⬜ Not started |
| U6 | Config & control (IOC CRUD, pipeline editor, capture start/stop) | ⬜ Not started |
| U7 | Docker image and Compose service | ✅ Done |

### Key decisions

- **Stack**: React 19 + Vite (SPA, no SSR), TypeScript strict, Tailwind v3, shadcn/ui
- **API client**: `openapi-fetch` + generated types from `docs/openapi.yaml`
- **Tables**: TanStack Table v8 (virtualization, column filters, sort)
- **Routing**: React Router v6
- **Charts**: Recharts; **Graph**: Cytoscape.js
- **Repo**: separate `wiremind-ui` — can open alongside `wiremind` in WebStorm workspace
- **CORS**: ✅ already configured in Go server; ports 3001 and 5173 are allowed by default

---

## Phase 12 — Advanced AI & Learning

Goal: improve agent accuracy over time and reduce LLM cost.

Cost governance details live in [AI_COSTING.md](AI_COSTING.md). Future code work
must use fake providers first and follow [TDD_RULES.md](TDD_RULES.md).

### Tasks

- [ ] **LLM cost controls** — O5 implements provider-neutral cost records, local budget ledger behavior, pre-call budget denial for fake providers, and structured `budget_exhausted` metadata; pricing catalog/config loading and live provider enforcement remain future work.
  - Pricing catalog: provider, model, currency, unit size, input/output token rates, optional cached-token rates, fixed call cost, and effective date
  - Budget scopes: per call, per agent, per run, per job, and future daily/monthly operator limits
  - Guard behavior: fail closed on unknown pricing, skip optional critique/fallback calls when budget is exhausted, preserve deterministic findings
  - Accounting: reconcile estimated cost with provider-reported usage from fake-provider tests before live provider wiring
  - Observability: expose selected provider, model, prompt tokens, completion tokens, estimated cost, actual cost, budget remaining, skipped-call reason, fallback reason, and pricing version
  - Operations: O8 documents the provider budget-exhaustion drill as a placeholder until provider runtime config and Prometheus-exported cost metrics exist.
- [ ] **Analyst feedback loop** — HITL corrections fed back into ChromaDB as negative examples
- [ ] **False positive suppression** — O5 adds local false-positive suppression impact metrics; runtime adjustment based on historical accuracy per rule remains future work.
- [ ] **Multi-LLM fallback** — O5 records fallback reason, retry count, terminal provider, quality delta, and cost delta; live fallback routing and `LLM_PROVIDER` env handling remain future work.
- [ ] **MITRE ATT&CK Navigator export** — generate `layer.json` files importable into ATT&CK Navigator
- [ ] **Confidence calibration** — O5 preserves raw versus calibrated confidence and reports Brier score/ECE; Platt scaling over labelled investigation history remains future work.
- [ ] **Agent self-critique** — add a "red-team" LLM pass that challenges each finding before reporting

AI observability details are tracked in [OBSERVABILITY_ROADMAP.md](OBSERVABILITY_ROADMAP.md#o5---ai-observability-and-quality).

---

## Status Summary

| Phase | Area | Status |
|-------|------|--------|
| 9A | Security & Access Control | 🟡 In Progress (CORS, API keys, permissions, and audit logging done; keys not required by default yet; rate limits and Vault pending) |
| 9B | Performance & Reliability | ⬜ Not started |
| 9C | n8n Delivery | 🟡 In Progress (O7 backend delivery observability contract done; workflow assets and real connectors pending) |
| 10  | Extended Input Sources | ⬜ Not started |
| 11  | Frontend Dashboard | 🟡 In Progress (U1, U2, U7, and API keys done; see [UI_PLAN_WS.md](UI_PLAN_WS.md)) |
| 12  | Advanced AI & Learning | ⬜ Not started |
