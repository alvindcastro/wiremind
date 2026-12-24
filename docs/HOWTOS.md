# How-Tos

Short recipes for common Wiremind tasks. For full runtime setup, use
[RUNBOOK.md](RUNBOOK.md). For code changes, apply [TDD_RULES.md](TDD_RULES.md)
before editing implementation files.

## Submit a PCAP Job

1. Place the PCAP under `data/`. Jobs can't read [other folders](RUNBOOK.md#folders-for-queued-jobs)
   unless you allow them.
2. Put the three [passwords](RUNBOOK.md#passwords) in `.env`, then start the stack:

```bash
docker compose up --build
```

3. Submit the job:

```bash
curl -X POST http://localhost:8765/api/v1/jobs \
  -H "Content-Type: application/json" \
  -d '{"input_path": "/root/data/sample.pcap", "output_path": "/root/output"}'
```

4. Poll the returned job ID:

```bash
curl http://localhost:8765/api/v1/jobs/<job_id>
```

5. When the status is `completed`, run the agents on it and read their findings:

```bash
docker compose run --rm agents python -m wiremind.main --job-id <job_id>
curl http://localhost:8765/api/v1/jobs/<job_id>/findings
```

`"latest": null` means nobody has analyzed the job. An empty `findings` list means
the agents ran and found nothing.

## Ask Claude About a Job

```bash
go build ./cmd/forensics
claude mcp add wiremind -- "$PWD/forensics" mcp
claude --tools ""      # no shell, so it can't read raw evidence
```

Then ask it to summarize the newest capture. See [MCP_SERVER.md](MCP_SERVER.md).

## Follow a Job Stream

```bash
curl -N http://localhost:8765/api/v1/jobs/<job_id>/stream
```

The current contract emits raw `Job` JSON snapshots. Typed progress events are
future contract work.

## Query Results

```bash
curl http://localhost:8765/api/v1/stats
curl http://localhost:8765/api/v1/flows
curl http://localhost:8765/api/v1/dns
curl http://localhost:8765/api/v1/tls
curl http://localhost:8765/api/v1/http
curl http://localhost:8765/api/v1/icmp
curl http://localhost:8765/api/v1/threats
```

Add `?job_id=<job_id>` to any of these to scope results to one job.

## Run Python Agents Locally

Start the Go API first, then from `python/`:

```bash
poetry install
python -m wiremind.main --url http://localhost:8765 --job-id <job_id>
```

Without `--job-id`, the agents mix evidence from every stored job and don't store
their findings. Read stored findings with:

```bash
curl http://localhost:8765/api/v1/jobs/<job_id>/findings
```

The agents read nested Go API shapes. If findings unexpectedly drop to zero,
check field paths before changing detection logic.

## Add or Change an API Endpoint

1. Add failing `internal/api` coverage first.
2. Update `docs/openapi.yaml` for request/response shape changes. A test fails when a schema
   and its Go type differ. A new schema goes in `contractTypes` in
   `internal/api/contract_test.go`.
3. Check Python client and UI contract impact.
4. Implement the smallest handler/store change.
5. Run:

```bash
go test ./internal/api ./internal/store
go test ./...
```

6. Update `API_PLAN.md`, `ARCHITECTURE.md`, or `RUNBOOK.md` if behavior changed.

## Add Parser or Enrichment Behavior

1. Add a focused parser/enrichment test or fixture first.
2. Prefer small, scrubbed fixtures under `testdata/`.
3. Preserve `FlowID` propagation into enrichment and persistence.
4. Run:

```bash
go test ./internal/input ./internal/parser
go test ./internal/enrichment
go test ./...
```

5. Sync `ARCHITECTURE.md`, `PHASE1.md`, or `PHASE2.md`.

## Add a Python Specialist Rule

1. Add failing pytest coverage with fake API data.
2. Preserve severity, confidence, evidence, and MITRE fields.
3. Preserve O5 normalized finding envelope fields.
4. Add `**_seen_in(event)` or `**_seen_in_flow(enriched)`, so the finding says where
   and when.
5. Put each address or name in its own field (`src_ip`, `dest_ip`, `query`, `sni`,
   `host`, `user_agent`), not only in the description. Masked output drops the
   description.
6. Test the rule on ordinary traffic too, not only on bad examples. The first DNS name
   rule raised 40 false alarms on one normal capture.
7. Use an identifier for `type`, such as `DNS_NXDOMAIN`. The API rejects free text.
   A new evidence field also needs `internal/models/finding.go`, `openapi.yaml`, and
   `internal/masking`; the API ignores fields it doesn't know.
8. Run:

```bash
cd python
python -m pytest tests/test_specialists.py tests/test_orchestrator.py -v
python -m pytest tests/ -v
```

8. Update `PHASE3.md`, `AI_ROADMAP.md`, or `ARCHITECTURE.md`.

## Change What A Model May See

Follow [MASKING.md](MASKING.md#changing-what-gets-out). A field that isn't listed in
`internal/masking/views.go` never leaves.

## Run The Postgres Tests

SQLite accepts things Postgres rejects, so run these after changing `internal/store`
or a stored model. Compose runs Postgres 15; these tests last ran on 16. Each test
creates its own schema and drops it.

```bash
WIREMIND_TEST_POSTGRES_DSN="host=localhost user=postgres password=<password> dbname=wiremind port=5432 sslmode=disable" \
  go test -tags integration ./internal/store -v
```

Without the variable the tests are skipped and still report `ok`. Check for
`--- PASS: TestPostgres...` in the output.

## Regenerate Go Types From OpenAPI

The repo has `oapi-codegen.yaml`, but `internal/api/generated.go` is not
currently committed.

```bash
go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest
oapi-codegen -config oapi-codegen.yaml docs/openapi.yaml
```

Only commit generated output if the task explicitly adopts generated types or
handlers as source-controlled project state.

## Run UI Integration Smoke

Use [UI_INTEGRATION_TESTING.md](UI_INTEGRATION_TESTING.md) for the backend/UI
compose path. Remember that the React app is in the sibling `wiremind-ui` repo,
not this backend repository.

## Capture Pprof During A Bounded Diagnosis Window

Profiling is disabled by default. Enable it through the config block or
`PROFILING_*` environment variables, keep listeners loopback-only unless there is
a clear operational reason, and use [RUNBOOK.md](RUNBOOK.md) for exact smoke and
safety steps.
