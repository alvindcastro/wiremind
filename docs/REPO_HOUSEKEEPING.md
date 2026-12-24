# Repo Housekeeping

This file tracks code smells, documentation hygiene, and safe cleanup ideas.
Code changes still require the test-first policy in [TDD_RULES.md](TDD_RULES.md).

## Current Code Smell Register

| Priority | Area | Smell | Next step |
|---|---|---|---|
| P0 | `internal/queue/redis.go` | Queue uses list pop semantics without durable ack/retry/dead-letter transitions. Worker crashes after pop can lose jobs. | Future TDD task for durable queue semantics and worker reliability. |
| P2 | `python/src/wiremind/agents/dns_names.py` | The random-name rule misses names under 12 characters and names built from real words, and flags about 0.4% of popular domains. It has not been tried on a capture of real malware. | Test it on a labelled malware capture, and add a list of known-good domains if false alarms show up. |
| P1 | `python/src/wiremind/agents/specialists.py` | The lateral movement agent treats `dst` as the server, but flows store their ends in sorted order. SMB and RPC flows are missed when the server's address sorts first: 18 of 18 in the 2024 exercise capture. A known-bad address that sorts first is missed too, because only `dst_threat` is checked. | Add failing tests with both orders, then check both ports and both threats. Expect ordinary domain controller traffic to be flagged, so decide first what is normal. |
| P1 | `python/src/wiremind/agents/specialists.py` | No agent reports a DNS lookup of a known-bad domain. `/threats` does list the flow. | Add a failing test with `domain_threats`, then a `DNS_MALICIOUS_DOMAIN` finding. |
| P2 | `python/src/wiremind/agents/correlation.py` | Every step of the attack chain is linked to the next, related or not. | Link steps that share a host or flow, behind failing tests. |
| P2 | `docker-compose.yaml` | Postgres and Grafana use a default password, and Redis has none. Ports are limited to this machine since 2026-12-24, so this only matters if they are opened up. | Read the passwords from `.env`, and refuse to start without them. |
| P1 | `internal/api/server.go`, `internal/enrichment` | IOCs added through the API update only the API process. The worker loads feed files at startup and never sees them. | Load stored IOCs in the worker, with a failing test first. |
| P1 | `internal/parser/pcap.go`, `internal/enrichment/beacon.go` | Beacon timing mixes both directions of a flow. A regular 15-second signal is missed once its replies are in the capture. | Add failing tests with replies and connection setup, then time one direction and group packets into bursts. |
| P1 | `internal/parser/http.go` | Requests are recognized by destination port, so HTTP on an unlisted port (8765 included) loses its requests and keeps only responses. | Detect requests by content behind failing parser tests. |
| P1 | `internal/parser/*_test.go` | DNS, HTTP, TLS, ICMP parser tests contain permanent fixture skips. | Add small scrubbed protocol fixtures and enable tests. |
| P1 | `cmd/forensics/main.go` | Worker loop, parse pipeline, output, persistence, heartbeat, and failure behavior are tightly coupled inside the CLI. | Extract a testable worker processor behind failing tests. |
| P1 | `python/src/wiremind/agents/specialists.py` | Lateral movement private-IP logic should verify the exact RFC1918 `172.16.0.0/12` range, not every `172.*` address. | Add failing specialist tests for public and private 172-space before changing logic. |
| P1 | `internal/enrichment/threatintel.go` | VirusTotal lookup path assumes IP endpoint while the enrichment pipeline can pass domains. | Add httptest coverage for domain indicators before changing provider routing. |
| P2 | `internal/store/postgres_test.go` | Store tests use SQLite, which can miss Postgres-specific JSON, migration, and query behavior. | Add integration-tagged Postgres coverage for persistence behavior that depends on Postgres. |
| P2 | `internal/api/server.go` | Protocol endpoints repeat limit parsing, store fallback, and JSON response patterns. | Refactor only behind endpoint behavior tests. |
| P2 | `docs/openapi.yaml` | The `DNSEvent` schema lists `query`, `qtype`, and `responses`; the API returns `questions`, `answers`, and `rcode`. `TLSEvent` drifts too. | Add a contract test, then correct the schemas and regenerate UI types. |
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
