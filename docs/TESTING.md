# Testing Guide

Wiremind uses test-first development for code changes. This guide collects the
commands and known local blockers that are otherwise spread across the runbook,
agent docs, and phase docs.

## Quick Matrix

| Area | Focused command | Broader command |
|---|---|---|
| Parser and input sources | `go test ./internal/input ./internal/parser` | `go test ./...` |
| Enrichment and threat intel | `go test ./internal/enrichment ./config` | `go test ./...` |
| API, OpenAPI-adjacent behavior, store | `go test ./internal/api ./internal/store` | `go test ./...` |
| Queue, worker, runtime config | `go test ./internal/queue ./internal/store ./config` | `go test ./...` |
| Observability helpers and config | `go test ./internal/observability ./deploy` | `go test ./...` |
| Python agents and tools | `cd python && python -m pytest tests/test_specialists.py tests/test_orchestrator.py -v` | `cd python && python -m pytest tests/ -v` |
| Python RAG, reporting, correlation | `cd python && python -m pytest tests/test_rag.py tests/test_reporting.py tests/test_correlation.py -v` | `cd python && python -m pytest tests/ -v` |
| Docker/runtime smoke | Follow `RUNBOOK.md` smoke sections | Full compose smoke only when needed |
| Docs-only changes | `rg` link/status scan and `git diff --check` | No code tests required |

## Checks On GitHub

`.github/workflows/ci.yml` runs on every pull request and on `main`:

| Check | What it runs |
|---|---|
| Go and Postgres tests | `go test ./...`, then the integration tests on Postgres 15. It fails if those are skipped. |
| Python tests | `python -m pytest tests/ -v` on Python 3.12 |
| API contract and Compose file | Validates `docs/openapi.yaml` and the Compose files |
| Build api image, Build agents image | Builds each image and starts it once |

It does not cover the full Compose stack, the UI (its own repository), or a real capture,
because captures are not committed. Run those yourself when a change affects them.

The checks need no secrets. Keep it that way: a pull request from a fork can run code in
them.

## A Separate Test Stack

To try a change in containers without touching the stack you use every day, start a second
one under another project name. It gets its own containers, images, network, and empty
database.

Save this as `noports.yaml` outside the repository. It stops the second stack from asking for
ports the first one already has:

```yaml
services:
  forensics: { ports: !reset [] }
  postgres: { ports: !reset [] }
  redis: { ports: !reset [] }
  prometheus: { ports: !reset [] }
```

Then run this from the project folder, naming only the services you need:

```bash
docker compose -p wmtest -f docker-compose.yaml -f <path>/noports.yaml up -d --build forensics worker prometheus
docker exec wmtest-forensics-1 wget -qO- http://127.0.0.1:8765/metrics
docker compose -p wmtest -f docker-compose.yaml -f <path>/noports.yaml down -v
```

- `-p wmtest` belongs in every command. `down -v` deletes the database of the project it is
  given, and without the name that's your real one.
- Nothing is published, so reach the services with `docker exec`.
- It uses the passwords in your `.env`. To test with others, add `--env-file <path>`.
- With Podman, use `podman` in place of `docker`.
- Freezing one service with `docker pause` is a good way to see what the others do when it
  hangs. That is how a mistake in the 15-second dependency check was found: with Postgres
  frozen, the workers looked gone.

## Test-First Requirement

For any Go, Python, OpenAPI, Docker, script, or UI integration behavior change:

1. Add the failing test first.
2. Run the narrow command and capture the failure.
3. Implement the smallest fix.
4. Re-run the focused command.
5. Run broader tests when the change touches shared contracts or runtime wiring.

Docs-only edits and read-only audits are normal exceptions.

## Go Notes

- `go test ./...` should be the default final check for backend changes.
- Offline PCAP tests do not need `libpcap`; live capture paths can require
  `pcap.h` headers depending on the local environment.
- Store tests use SQLite for speed and CGO-friendly coverage. Behavior that
  depends on Postgres (migrations, text encoding, SQL semantics) also has tests
  behind the `integration` build tag. Each test uses its own schema and drops it:

  ```bash
  WIREMIND_TEST_POSTGRES_DSN="host=localhost user=postgres password=<password> dbname=wiremind port=5432 sslmode=disable" \
    go test -tags integration ./internal/store -v
  ```

  Without the variable these tests are skipped and still report `ok`, so check the
  `-v` output for `--- PASS: TestPostgres...`.
- API tests use `httptest`. Contract changes should also update
  `docs/openapi.yaml`.
- Tests with goroutines or timers can pass here and fail on GitHub, whose machines have fewer
  processors. Run them with `-cpu 1,4 -count 20` first, and with `-race`.
- Observability tests should use fake transports, in-memory exporters, and
  `prometheus/testutil`; do not rely on live Sentry, Jaeger, or Prometheus for
  unit tests.

## Python Notes

From `python/`:

```bash
python -m pytest tests/ -v
```

Guidelines:

- Use fake clients, fake providers, or `respx`; unit tests must not call live
  APIs, live LLMs, ChromaDB cloud, Sentry, or external threat feeds.
- Preserve nested Go API response wrappers in fixtures: protocol records under
  `event`, flow details under `flow`.
- Agent findings should stay structured with severity, confidence, evidence,
  MITRE context, and O5 observability envelope fields.
- AI cost tests must use deterministic fixture pricing and prove over-budget
  calls are denied before any provider call happens.

## Fuzzing

The TLS parser has a fuzz test, because a capture can hold anything. The normal test run tries
only its two examples. After a change to `internal/parser/tls.go`, run it with random input:

```bash
go test ./internal/parser -run '^$' -fuzz FuzzExtractTLS -fuzztime 45s
```

## Fixture Gaps

Current parser tests include permanent skips for missing protocol fixtures:

- `internal/parser/dns_test.go`
- `internal/parser/http_test.go`
- `internal/parser/tls_test.go`
- `internal/parser/icmp_test.go`
- `internal/input/pcapng_test.go`

Treat fixture additions as test work, not production behavior changes. Keep
fixtures small, scrubbed, and intentionally named. Do not commit large PCAPs,
private captures, MaxMind databases, IOC feed snapshots, or logs.

## Common Blockers

| Symptom | Likely cause | Action |
|---|---|---|
| `pcap.h: No such file or directory` | Live capture dependency missing | Install `libpcap-dev` on Linux or Npcap on Windows; offline parser tests should still be usable. |
| Python import errors | Dependencies not installed in `python/` | Run `poetry install` or the project-approved equivalent before pytest. |
| `TestSchemasMatchWhatTheServerSends` fails | A Go type and its schema in `docs/openapi.yaml` differ | Correct the one that is wrong. If the contract changed, regenerate the types in `wiremind-ui`. |
| Tests pass but API docs changed | The test does not cover request bodies or error replies | Add or update API tests, then sync `docs/openapi.yaml`. |
| Store behavior differs in Docker | SQLite unit tests missed Postgres-specific behavior | Add a Postgres integration test and document the smoke path. |
| Compose smoke fails after code edits | Service was restarted without rebuild | Run `docker compose build <service> && docker compose up -d <service>`. |

## Useful Verification Commands

```bash
go test ./internal/parser ./internal/enrichment
go test ./internal/api ./internal/store
go test ./internal/queue ./internal/observability ./deploy
go test ./...
```

```bash
cd python
python -m pytest tests/test_specialists.py tests/test_orchestrator.py -v
python -m pytest tests/ -v
```

```bash
docker compose config
curl http://localhost:8765/health
curl http://localhost:8765/metrics
```
