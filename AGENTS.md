# Codex Agent Instructions - wiremind

These instructions are for Codex agents working in this repository. They are
source-controlled on purpose; local Claude and Junie state under `.claude/` and
`.junie/` is ignored and should not be treated as shared project truth.

## Read First

Start with these files before making changes:

- `README.md` for the product overview and phase status.
- `docs/README.md` for the documentation index.
- `docs/DEVELOPER_GUIDE.md` for contributor workflow, repo layout, and invariants.
- `docs/ARCHITECTURE.md` for package boundaries, data flow, and the API response shapes used by Python agents.
- `docs/RUNBOOK.md` for Docker, local development, logging, and troubleshooting.
- `docs/HOWTOS.md` for short task recipes.
- `docs/TESTING.md` for focused and broad verification commands.
- `docs/TROUBLESHOOTING.md` for runtime and test triage.
- `docs/NICE_TO_KNOW.md` for non-obvious project facts.
- `docs/REPO_HOUSEKEEPING.md` for code smells, documentation hygiene, and cleanup backlog.
- `docs/CODEX_AGENTS.md` for role-specific Codex agent profiles.
- `docs/TDD_RULES.md` for the strict test-first policy.
- `docs/CODEX_PHASE_CHECKLISTS.md` for active TDD task checklists.
- `docs/CODEX_TASK_PROMPTS.md` for reusable future-agent prompts.
- `docs/OBSERVABILITY_ROADMAP.md` before changing health, metrics, logs, tracing, Sentry, profiling, dashboards, alerts, or AI telemetry.
- `docs/AI_COSTING.md` before changing AI provider pricing, token accounting, budgets, fallback, or cost telemetry.
- `docs/MCP_ROADMAP.md` and `docs/MCP_SERVER.md` before MCP work.
- `docs/MASKING.md` before sending evidence to a model or changing `internal/masking`.
- `docs/openapi.yaml` before changing API handlers, clients, or UI integration.

## Project Shape

Wiremind is a Go + Python network forensics system.

- Go owns packet sources, parsing, enrichment, persistence, Redis jobs, REST API, metrics, and Docker runtime.
- Python owns the LangGraph AI agents, RAG helper, orchestration, correlation, and report generation.
- PostgreSQL is the audit store. Redis is the job queue. ChromaDB is meant for AI memory, but nothing uses it yet.
- The React UI lives in a separate sibling repo, `wiremind-ui`; this backend repo only contains compose integration and UI planning docs.

## Working Rules

- Use Go 1.26 or newer. `go.mod` declares `go 1.26.0`.
- Work on one task per branch, started from `main`. Push or open a pull request only when asked, and leave merging to a person. See `docs/DEVELOPER_GUIDE.md`.
- For code tasks, write or update a failing test before changing production code. Docs-only and read-only brainstorming are the normal exceptions.
- Run targeted Go tests for touched packages, and prefer `go test ./...` before handing off backend changes.
- From `python/`, run `python -m pytest tests/ -v` for Python agent changes.
- Treat `docs/openapi.yaml` as the API contract. Keep API handlers, docs, and generated/client-facing expectations in sync.
- Do not commit secrets, PCAPs, MaxMind databases, IOC feed snapshots, logs, `output/`, `.claude/`, or `.junie/`.
- Preserve existing Postgres/GORM bring-up fixes: advisory migration lock, disabled FK constraints during migration, `models.IPAddr`, and `FlowID` propagation in enrichment.
- Preserve the Python specialists' nested API field access. Protocol API records wrap protocol data under `event`; enriched flow details are under `flow`.

## Verification Shortcuts

Use the narrowest useful check first:

```bash
go test ./internal/parser ./internal/enrichment
go test ./internal/api ./internal/store
go test ./...
```

```bash
cd python
python -m pytest tests/ -v
```

For runtime and Docker checks, follow `docs/RUNBOOK.md` instead of inventing new commands.

## Documentation Sync

When behavior changes, update the closest status or runbook document in the same change:

- Parser, enrichment, or API behavior: `docs/ARCHITECTURE.md`, `docs/PHASE1.md`, `docs/PHASE2.md`, `docs/API_PLAN.md`.
- Python agents, orchestration, reports, or RAG: `docs/PHASE3.md`, `docs/AI_ROADMAP.md`, `docs/ARCHITECTURE.md`.
- Runtime, Docker, auth, jobs, or queues: `docs/RUNBOOK.md`, `docs/PHASE8.md`, `docs/PHASE9.md`.
- Observability, including health, metrics, logs, traces, Sentry, dashboards, alerts, profiling, or AI telemetry: `docs/OBSERVABILITY_ROADMAP.md`, `docs/RUNBOOK.md`, `docs/PHASE8.md`.
- What evidence may reach a model, or an MCP tool: `docs/MASKING.md`, `docs/MCP_SERVER.md`, `docs/MCP_ROADMAP.md`.
- Containers, packages, job flow, request checks, tables, or monitoring: the matching drawing in `docs/DIAGRAMS.md`.
- AI provider pricing, token budgets, fallback, or cost telemetry: `docs/AI_COSTING.md`, `docs/AI_ROADMAP.md`, `docs/OBSERVABILITY_ROADMAP.md`, `docs/RUNBOOK.md`.
- UI/backend contract or compose integration: `docs/UI_PLAN_WS.md`, `docs/UI_INTEGRATION_TESTING.md`, `docs/PHASE9.md`.
