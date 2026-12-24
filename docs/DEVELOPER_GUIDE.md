# Developer Guide

This is the short contributor guide for day-to-day Wiremind work. Use it with
[ARCHITECTURE.md](ARCHITECTURE.md), [RUNBOOK.md](RUNBOOK.md), and
[TDD_RULES.md](TDD_RULES.md).

## Repository Map

| Path | Owner | Notes |
|---|---|---|
| `cmd/forensics` | Go runtime | Cobra CLI for `parse`, `serve`, `worker`, and `mcp`. Worker orchestration currently lives here. |
| `config` | Go runtime | YAML config and environment overrides. Keep Docker env names in sync with the runbook. |
| `internal/input` | Go parser | Packet source adapters: PCAP file, PCAPNG, live capture, and pipe. |
| `internal/parser` | Go parser | Flow tracking plus DNS, TLS, HTTP, ICMP extraction. |
| `internal/enrichment` | Go enrichment | GeoIP, IOC, entropy, beacon, and threat-intel enrichment. |
| `internal/store` | Go persistence | GORM/Postgres persistence of evidence, jobs, and findings. Tests use SQLite, plus Postgres behind the `integration` tag. |
| `internal/queue` | Go jobs | Redis job queue and health helpers. Durable ack/retry remains future work. |
| `internal/api` | Go API | REST handlers, middleware, health, metrics, OpenAPI serving, and pprof gates. |
| `internal/mcpserver` | Go MCP | Tools for MCP clients. Reads only the masked endpoints. See [MCP_SERVER.md](MCP_SERVER.md). |
| `internal/masking` | Go privacy | Turns evidence into records that may be sent to a cloud model. See [MASKING.md](MASKING.md). |
| `internal/apikey` | Go security | Key format and permissions. A new endpoint goes in `Server.apiRoutes` with a permission, and in `openapi.yaml` with the same `x-permission`. |
| `internal/observability` | Go observability | Metrics, logging, Sentry, and OpenTelemetry helpers. |
| `python/src/wiremind` | Python AI | API client, LangGraph agents, RAG helpers, tools, correlation, and reports. |
| `python/tests` | Python tests | Pytest coverage with fake clients/providers and `respx` HTTP mocks. |
| `docs/openapi.yaml` | API contract | Source of truth for backend/UI/Python API shape. |
| `deploy` | Runtime config | Prometheus, Promtail, and observability config tests. |

The React UI is intentionally in a separate sibling repository, `wiremind-ui`.
This backend repo only carries compose integration and UI planning docs.

## Development Loop

For code work, this repository is strict TDD:

1. Read the nearest docs for the area you are touching.
2. Add or update the narrowest failing test first.
3. Run the narrow command and record the expected failure.
4. Make the smallest implementation change.
5. Run focused tests, then broader tests when the surface is shared.
6. Update docs after behavior is implemented and tested.

Docs-only and read-only analysis are exceptions.

## Branches And Pull Requests

Since 2026-12-24, each task gets its own short branch from an up-to-date `main`:

```bash
git switch main && git pull
git switch -c feat/m6-api-keys
```

- Name it `feat/`, `fix/`, `docs/`, or `chore/`, plus the task. Use the phase when there
  is one, such as `feat/m6-api-keys`.
- Keep it to one task. Something unrelated you find on the way goes into
  [REPO_HOUSEKEEPING.md](REPO_HOUSEKEEPING.md) or its own branch.
- Push early. A branch that was never pushed exists only on your disk.
- Before opening a pull request, run every suite in [TESTING.md](TESTING.md). GitHub runs
  them again on the pull request. If the change affects containers, start the stack too.
- Merge only when the checks are green.
- In the pull request, say what was not tested.
- A person merges it. Squash a branch that holds one change, and use a merge commit when
  its commits are worth keeping apart. Then delete the branch.

The repository is public. Check that a branch holds no keys, captures, or client names
before you push it.

## Local Setup

Use Docker for full-stack behavior and local Go/Python commands for focused
work.

```bash
# Full stack. Needs three passwords in .env, see "Passwords" in RUNBOOK.md.
docker compose up --build

# Go focused work
go test ./internal/parser ./internal/enrichment
go test ./internal/api ./internal/store

# Python focused work
cd python
python -m pytest tests/ -v
```

Go requires version 1.26 or newer. Python agent work expects Python 3.12 or
newer. Live capture requires `libpcap`/Npcap; offline PCAP parsing is pure Go.

## API Contract Rules

`docs/openapi.yaml` is the external contract. Update it when request or response
shapes change, and keep these in sync:

- Go handlers in `internal/api`
- Store/model behavior when persistence changes
- Python client and specialist fixture shape
- UI integration docs and generated UI types

`oapi-codegen.yaml` can generate `internal/api/generated.go`, but that file is
not currently committed. Treat generation as an opt-in development aid unless a
task explicitly adopts generated handlers or types.

## Important Invariants

- Python specialists expect nested API records: protocol data under `event`,
  enriched flow details under `flow`.
- Postgres migration bring-up depends on the advisory migration lock and
  disabled FK constraints during migration.
- `models.IPAddr` avoids pgx/GORM scan issues and should not be replaced with a
  bare `net.IP` without tests.
- `FlowID` propagation is the join key across parsed flows, enriched records,
  flow health, and persisted results.
- Prometheus labels must stay low-cardinality. Do not add job IDs, raw IPs,
  domains, PCAP paths, prompts, or evidence payloads as labels.

## Documentation Rules

When behavior changes, update the closest doc in the same change:

- Parser/enrichment/API: `ARCHITECTURE.md`, `PHASE1.md`, `PHASE2.md`,
  `API_PLAN.md`
- Python agents/reports/RAG: `PHASE3.md`, `AI_ROADMAP.md`,
  `ARCHITECTURE.md`
- Runtime/Docker/jobs/queues: `RUNBOOK.md`, `PHASE8.md`, `PHASE9.md`
- Observability: `OBSERVABILITY_ROADMAP.md`, `OBSERVABILITY_SLOS.md`,
  `RUNBOOK.md`
- AI cost controls: `AI_COSTING.md`, `AI_ROADMAP.md`
- UI/backend contract: `UI_PLAN_WS.md`, `UI_INTEGRATION_TESTING.md`

For cross-cutting workflow guidance, update this file plus [TESTING.md](TESTING.md),
[HOWTOS.md](HOWTOS.md), or [TROUBLESHOOTING.md](TROUBLESHOOTING.md) as needed.
