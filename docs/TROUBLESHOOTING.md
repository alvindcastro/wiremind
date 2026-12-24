# Troubleshooting

Use this as the first triage sheet. The full operator flow and observability
smoke commands remain in [RUNBOOK.md](RUNBOOK.md).

## First Checks

```bash
docker compose ps
curl http://localhost:8765/health
docker compose logs --tail=100 forensics
docker compose logs --tail=100 worker
docker compose logs --tail=100 agents
```

If a behavior changed recently, inspect the narrowest service first. Rebuild
changed services before restarting them.

```bash
docker compose build forensics
docker compose up -d forensics
```

## Runtime Symptoms

| Symptom | Likely cause | Fix |
|---|---|---|
| `forensics` exits immediately | Config missing or invalid | Confirm `config/config.yaml` exists and run `docker compose logs --tail=100 forensics`. |
| `agents` exits soon after startup | Normal: it runs once and stops. Exit code 1 means it could not read the API. | Check `docker compose logs --tail=100 agents` for `analysis_failed`. No AI key is needed. |
| `health` shows `postgres: not_initialized`, and jobs finish without saving anything | The database refused the password, was not ready, or is off in the config | Look for `failed to connect to postgres` in the `forensics` log. For `password authentication failed`, follow [Passwords](RUNBOOK.md#passwords), then restart `forensics` and `worker`. Otherwise check `DB_ENABLED` and `postgres`. |
| Compose says `required variable DB_PASSWORD is missing a value` (or Redis, or Grafana) | `.env` has no value for it | Add it. See [Passwords](RUNBOOK.md#passwords). |
| `redis-cli` or a program says `NOAUTH Authentication required` | Redis needs `REDIS_PASSWORD` since 2026-12-24 | Inside the container `redis-cli` logs in by itself. Elsewhere, set the password from `.env`. |
| Submitting a job returns `400` "outside the folders", or the job fails with that message | The path is not in `data` or `output` as the container sees it | Use `/root/data/...`, or [allow the folder](RUNBOOK.md#folders-for-queued-jobs). |
| `health` shows `redis: not_initialized`, and submitting a job returns `501` | Redis is off in the config, or did not answer while the API was starting | Check `REDIS_ENABLED` and `docker compose logs --tail=100 redis`, then restart `forensics`. |
| `active_worker_count: 0` | Worker is down or heartbeat has not appeared | `docker compose up -d worker`, then inspect worker logs. |
| `stale_worker_count > 0` | Worker stopped heartbeating | Restart worker and inspect crash or blocked job logs. |
| Parser and enrichment panels stay at zero after a queued job | Prometheus cannot read the worker, or the worker was built before 2026-12-24 | Rebuild and recreate `worker`, recreate `prometheus`, then look for `wiremind-worker` on http://localhost:9091/targets. |
| Worker logs `worker metrics are not available` | Port 8766 is taken, for example by a second worker on this machine | The worker still takes jobs. Set `WORKER_METRICS_ADDR` to another port. |
| Empty `/api/v1/flows` | No successful parse persisted yet | Submit a PCAP job and check job status. |
| GeoIP fields empty | MaxMind DBs missing | Place `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` under `data/`. |
| IOC matches always zero | IOC feeds missing | Populate `data/ioc/` using the runbook feed commands. |
| Compose says `no configuration file provided: not found` | It was run outside the project folder | `cd` into the folder with `docker-compose.yaml` first. |
| Postgres does not start because port 5432 is in use | Another project uses that port | Set `POSTGRES_HOST_PORT=5433` in `.env`. See [RUNBOOK.md](RUNBOOK.md#port-5432-is-already-in-use). |
| Another machine gets "connection refused" | Ports are open to the local machine only, on purpose | Use an SSH tunnel. See "Who can reach the services" in [RUNBOOK.md](RUNBOOK.md). |
| API returns `403` "origin not allowed" | The UI runs on an address that is not in the allowed list, such as Vite on 5174 because 5173 was busy | Free the port, or add the address to `CORS_ALLOWED_ORIGINS`. |
| API returns `403` "host not allowed" | The API was opened through a public-looking name | Use `localhost`, or add that address to `CORS_ALLOWED_ORIGINS`. |
| API returns `401` | The key is missing, unknown, revoked, or expired. The answer says which. | Run `forensics keys list`, then create a new key if needed. See "API keys" in [RUNBOOK.md](RUNBOOK.md#api-keys). |
| API returns `403` "this key does not have the ... permission" | The key works but may not do this | Use another key, or create one with that permission. |
| The UI shows no data after `API_KEYS_REQUIRED=true` and never asks for a key | The UI image is older than 2026-12-24 | Pull `wiremind-ui`, then `docker compose up -d --build wiremind-ui`. |
| The worker or a parse stops with `slice bounds out of range` in `tls.go` | A malformed TLS packet, in a version from before 2026-12-24 | Update and rebuild, then submit the capture again. |
| The UI keeps asking for a key | The dialog says why: unknown, revoked, or expired | Create a new one. See "API keys" in [RUNBOOK.md](RUNBOOK.md#api-keys). |
| The DNS page shows no names, or TLS no cipher, or HTTP no path | The UI image was built before these columns were fixed on 2026-12-24 | Pull `wiremind-ui`, then `docker compose up -d --build wiremind-ui`. |
| Claude Code shows `wiremind` as failed | The path in `claude mcp add` is wrong or not built | Run `./forensics mcp --help`, then add it again with a full path. |
| MCP tools say the API did not answer | The API is not running, or is on another address | Start it, or pass `--api-url`. |
| An MCP tool or `/masked/` endpoint refuses an address | It accepts tokens only | Use a token from an earlier result. See [MCP_SERVER.md](MCP_SERVER.md). |
| `unmask` says to run it in a terminal | It was run through a pipe, a script, or an AI client | Run it yourself in a normal terminal. With Podman, use `podman exec -it wiremind-forensics-1` instead of `podman compose exec`. |
| `unmask` says "not in this job" | Wrong `--job`, or the token was changed when copied | Use the job ID from the same answer as the token. |
| A token is not found | It comes from another job | Search again in this job. Tokens differ between jobs. |
| Older results vanish when filtering by `job_id` | Evidence stored before 2026-12-24 has no job | Parse the capture again, or query without `job_id`. |
| `/findings` returns `"latest": null` | No agent run was saved for that job | Run the agents with `--job-id <job_id>`. |
| Agents log `findings_not_stored` | They ran without `--job-id` | Expected for a run across all jobs. |
| Agents log `findings_not_saved` and exit 1 | Unknown job ID, or the API is down or has no database | Read the logged error: 404 is an unknown job, 501 is a disabled database. |
| Agents log `evidence_truncated` | The job has 10,000 or more records of one type | Later records were not analyzed. Raise `DEFAULT_LIMIT` in `client.py`. |
| `/threats` is empty | No known-bad match and no beacon | High entropy alone stopped counting on 2026-12-24. Check that `data/ioc/` is populated. |
| An IOC added through the API never matches | The worker loads feed files at startup and doesn't read the stored IOCs | Add it to a file in `data/ioc/` and restart the worker. |
| Findings count is zero with no agent errors | Python fixture or field-path drift | Confirm specialists read nested `event` and `flow` wrappers. |

## Database And Queue Checks

```bash
docker compose exec postgres psql -U postgres -d wiremind -c "\dt"
docker compose exec redis redis-cli LLEN wiremind:jobs
docker compose exec redis redis-cli --scan --pattern 'wiremind:workers:*'
```

Known bring-up fixes that should be preserved:

- Postgres advisory migration lock
- Disabled FK constraints during migration
- `models.IPAddr` for IP scanning/serialization
- `FlowID` propagation through enrichment and persistence

If old schema state is stuck in a local development volume, the destructive local
reset is:

```bash
docker compose down -v
docker compose up --build
```

Only do this for local development data that can be discarded.

## Test Failures

| Symptom | Likely cause | Fix |
|---|---|---|
| `pcap.h` missing | Live capture dependency absent | Install `libpcap-dev`/Npcap or avoid live-capture packages for the current check. |
| Go API tests fail after OpenAPI edit | Handler/spec drift | Add/update failing API tests first, then sync `docs/openapi.yaml`. |
| Store behavior differs from Docker | SQLite tests masked Postgres behavior | Add a Postgres-tagged integration path before changing persistence behavior. |
| Python tests import stale modules | Wrong working directory or env | Run from `python/` after installing dependencies. |
| Python HTTP mock misses route | Test fixture drift from OpenAPI | Compare fixture routes with `docs/openapi.yaml` and `internal/api/server.go`. |

## Log Patterns

Healthy API startup includes:

```json
{"level":"INFO","msg":"api server starting","addr":":8765"}
```

Healthy worker startup includes:

```json
{"level":"INFO","msg":"worker started, waiting for jobs...","worker_id":"<worker-id>"}
```

A completed job should produce a worker log with `stage:"completed"`,
`packet_count`, and `flow_count`.

## Known Local Environment Notes

- Prometheus is mapped to host port `9091`, not `9090`.
- Swagger UI is at `http://localhost:8765/docs`.
- Jaeger is at `http://localhost:16686`.
- Grafana is at `http://localhost:3000`.
- The Docker UI service is at `http://localhost:3001`; Vite dev UI is normally
  in the sibling `wiremind-ui` repo.
