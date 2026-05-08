# Repo Housekeeping

This file tracks code smells, documentation hygiene, and safe cleanup ideas.
Code changes still require the test-first policy in [TDD_RULES.md](TDD_RULES.md).

## Current Code Smell Register

| Priority | Area | Smell | Next step |
|---|---|---|---|
| P0 | `internal/queue/redis.go` | Queue uses list pop semantics without durable ack/retry/dead-letter transitions. Worker crashes after pop can lose jobs. | Future TDD task for durable queue semantics and worker reliability. |
| P0 | `internal/store/postgres.go` | Threat retrieval is narrower than the public "threats" promise; beacon/entropy paths are covered, IOC/threat-intel contexts need contract verification. | Add failing API/store tests proving expected `/api/v1/threats` scope before implementation. |
| P1 | `internal/parser/*_test.go` | DNS, HTTP, TLS, ICMP parser tests contain permanent fixture skips. | Add small scrubbed protocol fixtures and enable tests. |
| P1 | `cmd/forensics/main.go` | Worker loop, parse pipeline, output, persistence, heartbeat, and failure behavior are tightly coupled inside the CLI. | Extract a testable worker processor behind failing tests. |
| P1 | `python/src/wiremind/agents/specialists.py` | Lateral movement private-IP logic should verify the exact RFC1918 `172.16.0.0/12` range, not every `172.*` address. | Add failing specialist tests for public and private 172-space before changing logic. |
| P1 | `internal/enrichment/threatintel.go` | VirusTotal lookup path assumes IP endpoint while the enrichment pipeline can pass domains. | Add httptest coverage for domain indicators before changing provider routing. |
| P2 | `internal/store/postgres_test.go` | Store tests use SQLite, which can miss Postgres-specific JSON, migration, and query behavior. | Add integration-tagged Postgres coverage for persistence behavior that depends on Postgres. |
| P2 | `internal/api/server.go` | Protocol endpoints repeat limit parsing, store fallback, and JSON response patterns. | Refactor only behind endpoint behavior tests. |
| P2 | `oapi-codegen.yaml` and docs | Docs describe generated `internal/api/generated.go`, but the file is not committed and handlers are handwritten. | Document generated-code policy and decide later whether generated types become source-controlled. |
| P3 | `python/tests` | Some mocks may drift from actual OpenAPI/server routes and stats shapes. | Compare Python fixtures to `docs/openapi.yaml` before agent/client test cleanup. |
| P3 | Fixture docs | Sample PCAP fixture paths can drift from the current root `testdata/chargen-tcp.pcap` location. | Keep runbook and testing docs pointed at the actual tracked fixture path. |

## Safe Docs-Only Housekeeping

- Keep the documentation map in `README.md` current when adding a new guide.
- Keep `AGENTS.md` read-first docs aligned with this guide set.
- Use `rg` to scan for stale file names before changing docs.
- Run `git diff --check` before handoff.
- Prefer adding focused docs over expanding long phase files with operational
  content.

## Requires TDD Before Code Changes

- Queue reliability and worker extraction
- API threat scope changes
- Parser fixture enablement
- Python specialist detection corrections
- Threat-intel provider routing
- API handler refactors
- Store integration-test expansion

## Source-Control Hygiene

Ignored or local-only artifacts include:

- `.env`
- `data/*.pcap`, `data/*.mmdb`, `data/ioc/`
- `output/`, `logs/`, generated reports
- Python caches and virtualenvs
- IDE state and local agent memory
- SQLite/database scratch files

Before broad cleanup, check what is tracked:

```bash
git status --short
git ls-files
```

Do not delete or revert dirty files unless the owner explicitly asks for it.
