# Ask Claude About A Capture

`forensics mcp` lets Claude Code, or any other MCP client, query the captures you
have processed. It only reads, and it replaces addresses and names with tokens
before anything leaves your machine.

## Connect

You need a running API with at least one completed job (see
[RUNBOOK.md](RUNBOOK.md)).

```bash
# From the repository root
go build ./cmd/forensics
docker compose exec forensics ./wiremind keys create --name claude --allow masked
claude mcp add wiremind -e WIREMIND_API_KEY=<key> -- "$PWD/forensics" mcp
claude mcp list        # wiremind should show "Connected"
```

Claude Code starts the command itself, so there is nothing to keep running. It needs
no config file or database access. If your API is not on `http://127.0.0.1:8765`, add
`--api-url` or set `WIREMIND_API_URL`.

**Give this key `masked` and nothing else.** Claude Code can read its own settings, so
assume it knows the key. With only `masked`, the key never opens a real address or name.
More about keys is in [RUNBOOK.md](RUNBOOK.md#api-keys), with the form for Podman. The key
is optional until keys are required.

Without Go, use the command inside the running container. To pass the key, add
`-e WIREMIND_API_KEY=<key>` after `exec`:

```bash
claude mcp add wiremind -- docker compose -f "$PWD/docker-compose.yaml" exec -T forensics ./wiremind mcp
```

With Podman (type `podman.exe` in a WSL shell):

```bash
claude mcp add wiremind -- podman exec -i wiremind-forensics-1 ./wiremind mcp
```

Under Podman, both forms answer and list the seven tools. Neither was tried from Claude
Code itself, or with Docker.

Then ask, for example:

- "List my Wiremind captures and summarize the newest one."
- "Which hosts in that capture had failed DNS lookups?"
- "Investigate the busiest private address. What did it connect to?"

File names are hidden, so refer to a capture by its job ID or by when you processed it.

## Keep Claude Away From The Raw Evidence

The tools below cannot return raw evidence. Claude Code can still get it another way:
it has a shell and can read files, and the API, database, and PCAPs are on the same
machine. For an investigation, start it without its built-in tools:

```bash
claude --tools ""
```

Anything you type goes to the model provider as well. If you paste a real address into
the chat, masking can't help.

## Tools

| Tool | Returns |
|---|---|
| `list_jobs` | Processed captures, newest first |
| `capture_overview` | Time range, counts, protocols, busiest hosts and ports, flagged flows, findings by type |
| `search_flows` | Flows, filtered by host, port, protocol, or flagged only |
| `search_events` | DNS, TLS, HTTP, or ICMP events, filtered by name, address, or flow |
| `get_flow` | One flow with its events and findings |
| `investigate_host` | One address: traffic, peers, ports, lookups, names that point to it, findings |
| `get_findings` | What the detection rules found |

Each one reads a single `/api/v1/masked/` endpoint, described in
[openapi.yaml](openapi.yaml).

## Reading The Answers

- **Tokens** such as `ip-private-12928bea6ece` stand for one value within one job. The
  same host has a different token in another job. [MASKING.md](MASKING.md) lists what
  stays readable.
- **`ip_a` and `ip_b` have no direction.** Flows store their two addresses in sorted
  order. The end with the lower port is probably the server, and the tools treat it
  that way when they list service ports.
- **"Not analyzed" does not mean clean.** It means the agents have not run on that job
  with `--job-id`.
- **A claim is only as good as its evidence.** Ask for the flow or finding behind it.

## Look Up A Token

Run this in your own terminal, with the job ID and tokens from Claude's answer:

```bash
docker compose exec forensics ./wiremind unmask --job <job_id> <token>...
```

With Podman, use `podman exec -it wiremind-forensics-1` in place of
`docker compose exec forensics`. Without containers, use `./forensics unmask` and set the `DB_*` variables from
[RUNBOOK.md](RUNBOOK.md) if your database is not the default one.

To look up tokens without database access, ask the API. It prompts for a key that allows
`unmask`:

```bash
./forensics unmask --api-url http://127.0.0.1:8765 --job <job_id> <token>...
```

- Don't run it with `!` inside Claude Code or paste the result into the chat. Either one
  sends the real value to the model provider.
- It refuses to run without a terminal, so Claude doesn't use it by accident. This is a
  guard rail, not a lock: a program can imitate a terminal. The lock is not giving Claude
  a shell.
- Every lookup is recorded in the `token_lookups` table, with the name of the key but
  without the real value.

## Limits

- A page has 25 records by default and 100 at most, and stops at about 32 KB. Claude
  asks for the next page when it needs one.
- An event lists at most 30 DNS answers or cipher suites, and says how many it left out.
- Every search reads the whole job. A job with 100,000 flows and 50,000 DNS events takes
  about 3 seconds. The 2024 exercise capture takes under 0.1 seconds.
- Evidence stored before 2026-12-24 belongs to no job and can't be reached. Parse the
  capture again.
- It works for one person on one machine. Sharing it needs the rest of
  [M6](M6_PLAN.md) first.

## How It Works

```
Claude Code ──stdin/stdout──► forensics mcp ──HTTP──► /api/v1/masked/ ──► PostgreSQL
                              (no masking key,         (checks the API key,
                               no raw evidence)         masks every record)
```

- The API does the masking, so the MCP process has nothing to leak.
- Filters accept tokens only. If real addresses were accepted, a model could try them one
  by one and learn which token belongs to each.
- The model never sees text copied from a packet, so a hostile domain name or user agent
  can't carry instructions to it.
- Stdout carries the protocol. The command logs to stderr.

## Changing It

| To change | Edit | Test |
|---|---|---|
| What a tool is called, says, or accepts | `internal/mcpserver/server.go` | `go test ./internal/mcpserver` |
| What an endpoint returns | `internal/api/masked.go`, `openapi.yaml` | `go test ./internal/api -run Masked` |
| Which fields may leave | `internal/masking/views.go` | `go test ./internal/masking` |
| How the command starts and logs | `cmd/forensics/mcp.go` | `go test ./cmd/forensics` |

Rules that must keep holding:

- Tools read only from `/api/v1/masked/`. A test sends hostile IDs to check.
- No tool turns a token back into its real value. Only `forensics unmask` and the endpoint
  behind it do, and that endpoint always needs a key with `unmask`.
- Tools that change something wait for M7.
