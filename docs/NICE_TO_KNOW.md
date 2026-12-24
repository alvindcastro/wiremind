# Nice To Know

These are non-obvious project facts that are useful during reviews,
housekeeping, and onboarding. This is not the feature backlog; use
[NICE_TO_HAVE.md](NICE_TO_HAVE.md) for future feature ideas.

## Architecture Facts

- Go owns packet input, parsing, enrichment, persistence, Redis jobs, REST API,
  metrics, and Docker runtime.
- Python owns LangGraph agents, RAG, tools, correlation, reporting, and AI
  observability helpers.
- The UI is separate in `wiremind-ui`. Backend UI work here should usually be
  contract, compose, or documentation work.
- `docs/openapi.yaml` is the API contract, even when handlers are handwritten.

- The Python agents are fixed rules. No AI model is called, and nothing reads
  `ANTHROPIC_API_KEY`.
- Agent findings are stored only when a run has `--job-id`.
- `src_ip` and `dst_ip` on a flow are the two addresses in sorted order, compared as
  text. They don't say who opened the connection, and nothing else in the evidence
  does either. Check both ports before calling one end the server.
- `/api/v1/masked/` is the only part of the API that MCP tools may read.

## API Shape Facts

Python specialists depend on nested response shapes:

- DNS: `event.questions[].name`, `event.rcode`
- TLS: `event.sni`, `event.cipher_suites[]`, `sni_threat.is_malicious`
- HTTP: `event.user_agent`, `event.host`, `host_threat.is_malicious`
- Lateral movement: `flow.src_ip`, `flow.src_port`, `flow.dst_ip`, `flow.dst_port`,
  `src_threat.is_malicious`, `dst_threat.is_malicious`
- Beaconing: top-level `is_beacon`, `beacon_interval_s`, `beacon_jitter`

Do not flatten these shapes without updating Go tests, Python tests, OpenAPI,
and docs together.

## Persistence Facts

- Postgres is the audit store; Redis is job queue state; ChromaDB is meant for AI memory, but nothing uses it yet. The RAG helper in `python/src/wiremind/knowledge` matches keywords in memory, and `wiremind.main` does not start it.
- `flow_id` is not unique across captures. Join flows and events on `job_id` plus
  `flow_id`.
- Evidence stored before 2026-12-24 has an empty `job_id`.
- The `masking_keys` table holds the key behind masked tokens. Replacing it
  changes every token issued before, so keep it with database backups.
- `token_lookups` records which masked tokens were looked up, by job, time, and key name. It
  never holds the real value. The key name is empty for a lookup made with database access.
- An API key that is sent always counts, even while keys are optional. So a `masked` key
  gets `403` on raw evidence that a request without any key can still read.
- `API_KEYS_REQUIRED` treats a typo as `true`, so that a mistake never opens the API.
- The Postgres and Grafana images read their password variable only when they create their
  data. Changing it in `.env` later changes what the API sends, not what the database expects.
- `postgresDSN` puts quotes around the password. Without them an empty password makes the
  driver read `dbname=wiremind` as the password.
- GORM migration uses an advisory lock to avoid API/worker migration races.
- FK constraints are disabled during migration because an earlier GORM relation
  direction produced blocking constraints.
- `models.IPAddr` exists because raw `net.IP` did not scan cleanly from database
  values in prior bring-up work.

## Observability Facts

- `/health`, `/metrics`, `/docs`, and `/openapi.yaml` are public operational
  routes.
- Each process counts its own work. What a worker parses is on the worker's `/metrics`, so
  dashboards add the processes up with `sum`.
- The API refreshes its queue and dependency numbers every 15 seconds, so they can be that
  old on `/metrics`. `/health` always looks again.
- Metrics must avoid high-cardinality labels such as `job_id`, raw IPs,
  domains, paths, prompts, and packet evidence.
- Sentry tests use fake transports; tracing tests use in-memory exporters.
- Profiling is disabled by default and should stay gated by loopback/token
  controls.

## Local Files To Keep Out Of Git

Do not commit:

- `.env` or secrets
- PCAPs outside approved tiny fixtures
- MaxMind `.mmdb` databases
- IOC feed snapshots
- logs, `output/`, generated reports, local DB files
- `.claude/`, `.junie/`, IDE state, Python cache directories

## Generated File Policy

`oapi-codegen.yaml` writes `internal/api/generated.go`, but that generated file
is not currently source-controlled. Generate it only when useful locally unless a
task explicitly changes the source-control policy for generated API code.

## Review Posture

For reviews, prioritize:

- Contract drift between `docs/openapi.yaml`, Go handlers, Python client/tests,
  and UI docs
- Job loss or duplicate processing risks in queue/worker paths
- Missing tests around persistence, runtime, and API behavior
- High-cardinality metrics or unredacted logs
- Changes that bypass the test-first rule
