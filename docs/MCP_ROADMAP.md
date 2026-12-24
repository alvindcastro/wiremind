# MCP Roadmap

Plan and status for letting MCP clients such as Claude Code query Wiremind
evidence. For how MCP and network tooling fit together, see
[MCP_NETWORK_GUIDE.md](MCP_NETWORK_GUIDE.md).

**Direction:** Wiremind becomes an MCP server first: a read-only `forensics mcp`
subcommand in Go that wraps the REST API. Go and Python keep talking over REST.
The Python agents become MCP clients only once a model chooses their tools.

| Phase | Goal | Status |
|---|---|---|
| M0 | Current toolchain and dependencies | Done 2026-12-24 |
| M1 | Evidence belongs to a job | Done 2026-12-24 |
| M2 | Evidence queries return correct results | Done 2026-12-24 |
| M3 | Agent findings are correct and job-scoped | Done 2026-12-24 |
| M4 | Findings are stored and readable through the API | Done 2026-12-24 |
| Masking | Evidence is masked before a cloud model sees it | Core done 2026-12-24, wired in with M5 |
| M5 | `forensics mcp` over stdio, read-only | Next |
| M6 | API keys, then `/mcp` over HTTP | Not started. Needed before a second person uses the server. |
| M7 | Write tools and MCP clients | Not started |

**Decided 2026-12-24:** one person uses Wiremind at first, so M5 comes before the
authentication in M6. Until then, keep ports 8765 (API, no login) and 5432
(Postgres, default password) off shared networks.

Code phases follow [TDD_RULES.md](TDD_RULES.md). What changed in each finished
phase is in [CHANGELOG.md](../CHANGELOG.md).

## M0 - Toolchain And Dependencies

- [x] Go 1.26 in `go.mod`; Docker builds with Go 1.27. The MCP Go SDK needs 1.25+.
- [x] Go dependencies updated, including OpenTelemetry, Sentry, Prometheus, and Redis.
- [x] Python moved to LangGraph 1.x. Unused `langchain`, `fastapi`, and `uvicorn` removed.
- [ ] Docker images rebuilt and smoke-tested. Docker was not available where this was done.

## M1 - Job Scoping

- [x] Every evidence record has a `job_id`, and `?job_id=` works on every evidence endpoint.
- [x] Flows are unique per job, not globally.
- [x] Existing Postgres databases migrate at startup. Older evidence keeps an empty `job_id`.
- [x] `parse` and `parse --async` runs have job rows.

## M2 - Query Correctness

- [x] `/dns?query=` searches the queried names.
- [x] `/threats` covers known-bad IPs, known-bad domains, and beacons, with `threat_reasons`.
- [x] `/stats` counts stored evidence.
- [x] HTTP events carry their capture time.
- [x] Hostile bytes in captured text no longer discard the whole job.

## M3 - Agent Correctness

- [x] Each finding is reported once.
- [x] `--job-id` limits a run to one capture.
- [x] Agents read up to 10,000 records per type, not 100, and log a warning at the limit.

## M4 - Stored Findings

- [x] `POST` and `GET /api/v1/jobs/{id}/findings` in `openapi.yaml`.
- [x] Findings, attack chain, and summary stored by job and run.
- [x] The Python agents save their results when run with `--job-id`.
- [x] Agent runs start on demand. An automatic start after each job can come later.
- [x] Addresses and names have their own fields, so findings can be masked.
- [x] Every finding has the flow and capture time of its evidence.

## Masking

**Decided 2026-12-24:** capture evidence is masked before it reaches a cloud
model. How it works and how to extend it: [MASKING.md](MASKING.md).

- [x] `internal/masking` replaces addresses, names, URLs, and other packet text
      with stable tokens, such as `ip-private-12928bea6ece`.
- [x] Masked records have their own types, so a new model field stays private
      until someone approves it. A test plants a marker in every text field and
      fails if one gets out.
- [x] One key per database, created on first use. Every analyst gets the same
      token for the same host in a job. No API endpoint reads or writes the key.
- [ ] The API serves masked records, so an analyst's machine and the MCP process
      never hold the key or, for MCP calls, the raw evidence.
- [ ] People can turn a token back into its real value. This happens on the
      server, needs its own permission, and is logged. It is never an MCP tool,
      because a model could then undo the masking.

What the model still sees: ports, protocols, sizes, times (UTC), countries, public
top-level domains, known HTTP clients, and threat verdicts. It can't see that a
name belongs to Microsoft, or that one looks randomly generated.

Masking protects evidence from the model provider, not from colleagues. Until M6
adds authentication, anyone who can reach the API can read the raw evidence.

## M5 - `forensics mcp` Over stdio

Proposed tools: `list_jobs`, `capture_overview`, `search_flows`,
`search_events`, `get_flow`, `investigate_host`, and `get_findings`.

- [ ] Every tool returns masked records only, and accepts tokens as arguments.
- [ ] Paging on evidence endpoints, with a stable order.
- [ ] Compact rows and size limits. 100 full flows are about 85 KB of JSON.
- [x] No HTTP headers in masked records, so no credentials or cookies.
- [ ] Packet-derived text marked as untrusted.
- [ ] Logs go to stderr. Other subcommands log to stdout, which stdio MCP reserves for messages.

Left out on purpose: capture start/stop (a mock), pipeline config (stored but
never read), adding IOCs (the worker never sees them), and delivery approval (a
human decision).

## M6 - Authentication And HTTP

- [ ] API keys with read and admin scopes (Phase 9A in [PHASE9.md](PHASE9.md)), one
      per person, plus a separate permission to unmask.
- [ ] Stateless Streamable HTTP at `/mcp`, with `Origin` validation.
- [ ] Trace context from MCP `_meta` joined to the existing OpenTelemetry spans.

## M7 - Write Tools And MCP Clients

- [ ] `POST /api/v1/jobs` accepts only paths inside allowed folders.
- [ ] `submit_pcap`, admin scope only.
- [ ] MCP clients in the Python agents, once a model chooses the tools.
