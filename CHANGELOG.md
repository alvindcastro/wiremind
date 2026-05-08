# Changelog

## Unreleased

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
