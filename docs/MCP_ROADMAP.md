# MCP Roadmap

Plan and status for letting MCP clients such as Claude Code query Wiremind
evidence. For how MCP and network tooling fit together, see
[MCP_NETWORK_GUIDE.md](MCP_NETWORK_GUIDE.md).

To use the server, read [MCP_SERVER.md](MCP_SERVER.md).

**Direction:** Wiremind is an MCP server first: a read-only `forensics mcp`
subcommand in Go that wraps the REST API. Go and Python keep talking over REST.
The Python agents become MCP clients only once a model chooses their tools.

| Phase | Goal | Status |
|---|---|---|
| M0 | Current toolchain and dependencies | Done 2026-12-24 |
| M1 | Evidence belongs to a job | Done 2026-12-24 |
| M2 | Evidence queries return correct results | Done 2026-12-24 |
| M3 | Agent findings are correct and job-scoped | Done 2026-12-24 |
| M4 | Findings are stored and readable through the API | Done 2026-12-24 |
| Masking | Evidence is masked before a cloud model sees it | Done 2026-12-24 |
| M5 | `forensics mcp` over stdio, read-only | Done 2026-12-24 |
| M6 | API keys, then `/mcp` over HTTP | [Plan](M6_PLAN.md) approved, step 1 done. Paused before step 2. Needed before a second person uses the server. |
| M7 | Write tools and MCP clients | Not started |

**Decided 2026-12-24:** one person uses Wiremind at first, so M5 comes before the
authentication in M6. Until then, all ports are open to this machine only.

Code phases follow [TDD_RULES.md](TDD_RULES.md). What changed in each finished
phase is in [CHANGELOG.md](../CHANGELOG.md).

## M0 - Toolchain And Dependencies

- [x] Go 1.26 in `go.mod`; Docker builds with Go 1.27. The MCP Go SDK needs 1.25+.
- [x] Go dependencies updated, including OpenTelemetry, Sentry, Prometheus, and Redis.
- [x] Python moved to LangGraph 1.x. Unused `langchain`, `fastapi`, and `uvicorn` removed.
- [x] Images rebuilt and smoke-tested on 2026-12-24 with Podman. Docker itself was not tested.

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
- [x] The API serves masked records, so an analyst's machine and the MCP process
      never hold the key or, for MCP calls, the raw evidence.
- [x] People can turn a token back into its real value with `forensics unmask`. It needs
      a terminal, and each lookup is recorded. It is never an MCP tool, because a model
      could then undo the masking.
- [x] Unmasking has its own permission, `unmask`, given to a key (M6, step 1).

What the model still sees: ports, protocols, sizes, times (UTC), countries, public
top-level domains, known HTTP clients, and threat verdicts. It can't see that a
name belongs to Microsoft, or that one looks randomly generated.

Masking protects evidence from the model provider, not from colleagues. Until M6
adds authentication, anyone who can reach the API can read the raw evidence.

## M5 - `forensics mcp` Over stdio

Tools: `list_jobs`, `capture_overview`, `search_flows`, `search_events`, `get_flow`,
`investigate_host`, and `get_findings`. Setup is in [MCP_SERVER.md](MCP_SERVER.md).

- [x] Every tool returns masked records only, and accepts tokens as arguments. Real
      addresses are refused, so a model can't test guesses.
- [x] Paging on the masked endpoints, with a stable order. The raw endpoints still have
      only a limit.
- [x] Pages stop at 100 records or about 32 KB.
- [x] No HTTP headers in masked records, so no credentials or cookies.
- [x] No text copied from a packet reaches the model, so none has to be marked as untrusted.
- [x] Logs go to stderr. Other subcommands log to stdout, which stdio MCP reserves for messages.
- [x] Flows don't claim a direction, because the parser doesn't record one.
- [x] Checked on the 2024 exercise capture: 120 tool calls, 866 real values, none leaked.
- [ ] Used in a real investigation with a model. So far only the tools were tested.

**Known gap:** masking covers these tools, not the rest of the machine. An AI client with
a shell can read the raw API, the database, or a PCAP. MCP_SERVER.md says how to start
Claude Code without one. M6 closes the API part of the gap.

Left out on purpose: capture start/stop (a mock), pipeline config (stored but
never read), adding IOCs (the worker never sees them), and delivery approval (a
human decision).

## M6 - Authentication And HTTP

The plan is in [M6_PLAN.md](M6_PLAN.md).

- [x] API keys, one per person or program, with five permissions. Optional for now.
- [ ] Default passwords gone from Postgres, Redis, and Grafana.
- [ ] The UI sends a key.
- [ ] Keys required by default.
- [ ] Stateless Streamable HTTP at `/mcp`, with `Origin` validation.
- [ ] `POST /api/v1/jobs` accepts only paths inside allowed folders (moved from M7).
- [ ] Trace context from MCP `_meta` joined to the existing OpenTelemetry spans.

## M7 - Write Tools And MCP Clients

- [ ] `submit_pcap`, admin scope only.
- [ ] MCP clients in the Python agents, once a model chooses the tools.
