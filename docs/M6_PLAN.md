# M6 Plan - API Keys

Status on 2026-12-24: approved. Step 1 is done. **Paused before step 2**, which has not been
started. Its notes are under [Step 2 In Detail](#step-2-in-detail).

While it is paused:

- Keys work but are optional, so a program that sends none can still read raw evidence.
- Postgres and Grafana still use the password in this repository, and Redis has none.
- So keep every port on one machine, and don't let a second person connect yet.
- Leave `API_KEYS_REQUIRED` off, because the UI cannot send a key until step 3.

**Goal:** a second person can use Wiremind safely, and an AI client can be given access
that never shows it a real address or name.

**Not in M6:** user accounts with passwords, single sign-on, rate limits, and Vault. They
stay in [PHASE9.md](PHASE9.md).

## What Was Open Before Step 1

Checked on 2026-12-24. Step 1 adds the keys for the first gap. The other two are step 2.

| Gap | Why it matters |
|---|---|
| The API asks for no login | Anyone who can reach it reads all raw evidence. |
| Postgres uses a password that is in this public repository. Grafana does too, and Redis has none. | Keys on the API alone would not help. With that password, a program on the same machine read all 194 flows of the test capture straight from the database. |
| A submitted job can name any input file and any output folder | A person who may only submit captures could make the worker read or write other files in its container. |

## Permissions

Each key has a name and a list of permissions:

| Permission | Allows |
|---|---|
| `masked` | The `/api/v1/masked/` endpoints and MCP |
| `read` | Raw evidence, jobs, and findings |
| `write` | Submitting captures, saving findings, and delivery decisions |
| `admin` | Changing threat lists and settings, and live capture |
| `unmask` | Looking up a masked token |

No permission includes another, so `admin` cannot unmask unless the key says so. Typical
keys:

| For | Permissions |
|---|---|
| An AI client | `masked` only |
| An analyst | `read`, `write`, `unmask` |
| The Python agents | `read`, `write` |

A key with `read` already shows real values. `unmask` controls the shortcut from a token
to its value, and records who used it.

## How Keys Work

- `forensics keys create --name sam --allow read,write`, plus `keys list` and
  `keys revoke`. They need database access, so there is no first-login problem and no
  endpoint that creates keys.
- The key is random and shown once. The database keeps only its hash.
- Keys expire after 90 days unless `--expires` says otherwise.
- Clients send `Authorization: Bearer <key>`. A key in a URL is refused, because URLs end
  up in logs.
- Every route must name its permission. A test fails if a new route does not.
- `/health`, `/metrics`, `/docs`, and `/openapi.yaml` stay open. `/metrics` holds counts and
  no addresses. Without a key, `/health` returns only `status`.
- Each request with a key is logged with the key's name, route, and status. Refused
  requests are logged too. The key itself never is.

`API_KEYS_REQUIRED` starts as `false`, so nothing breaks on the day it is merged. It
becomes `true` by default once the UI can send a key.

## Steps

One branch and pull request each. Tests come first.

1. **`feat/m6-api-keys`** (done) - keys, permissions, the `keys` command, and logging. The Python
   agents and `forensics mcp` read their key from `WIREMIND_API_KEY`. Token lookups work
   through the API and record the key's name.
2. **`fix/side-doors`** - Postgres, Redis, and Grafana passwords come from `.env`, with no
   default. Jobs may only read from and write to allowed folders (moved here from M7).
   Existing databases need their password changed by hand, so the runbook gets steps.
3. **UI, in the `wiremind-ui` repository** - ask for the key, keep it until the tab closes,
   and send it with each request.
4. **`feat/m6-require-keys`** - `API_KEYS_REQUIRED` defaults to `true`.
5. **`feat/m6-mcp-http`** - MCP at `/mcp`, always with a `masked` key, with the same seven
   tools. It calls only the masked endpoints, using the caller's own key.

A second person can start after step 4. Step 5 is a convenience: until then they run
`forensics mcp` on their own machine.

## Step 2 In Detail

Nothing here is built or tested yet.

**Passwords**

- The same password is in `docker-compose.yaml` four times: for the `forensics` and `worker`
  services, for Postgres, and for Grafana. `config/config.yaml` has another default for
  running without containers. The runbook repeats the Grafana one.
- Replace them with `DB_PASSWORD`, `REDIS_PASSWORD`, and a new Grafana variable from
  `.env`. Compose should stop with a clear message when one is missing: `${NAME:?message}`.
- The program already reads `DB_PASSWORD` and `REDIS_PASSWORD`. Compose does not pass the
  Redis one on, and the `redis` service needs `--requirepass`.
- An existing database keeps its old password, because the Postgres image reads
  `POSTGRES_PASSWORD` only when it creates the database. The runbook needs the steps to
  change it: `ALTER USER`, then `.env`, then recreate the containers. The same goes for
  Grafana.
- The checks on GitHub run `docker compose config`, so they need placeholder values.

**Folders for jobs**

- `POST /api/v1/jobs` accepts any `input_path` and `output_path`. The worker reads the first
  and writes to the second without a check.
- Allow input from `data` and output to `output` by default, with a setting for more.
- Resolve `..` and symbolic links before comparing. Check in the API, to answer `400`, and
  again in the worker, because anyone who can reach Redis can add a job.
- `forensics parse` is run by a person on their own files, so it stays unrestricted. With
  `--async` it uses the same queue, so decide what the worker does with those jobs.

**Tests to write first**

- No default password is left in the Compose files.
- Paths outside the folders are refused: absolute, with `..`, and through a link.
- The 2024 exercise capture still runs from start to finish.

## Done When

- [x] With keys required and none sent, every endpoint except the four open ones answers `401`. With the wrong
      permission it answers `403`.
- [x] A `masked` key cannot get a real address or name from any endpoint, checked on the
      2024 exercise capture.
- [x] A revoked or expired key stops working on the next request.
- [x] No key appears in the logs. Traces and Sentry record no headers.
- [ ] The default passwords no longer open Postgres, Redis, or Grafana.
- [ ] The agents, MCP server, UI, and Prometheus work with keys required.

## Decisions

Made on 2026-12-24:

1. **A second person connects through an SSH tunnel** that may reach only the UI and the
   API. Ports stay closed to the network, and SSH encrypts the traffic.
2. **The API looks up tokens for keys with `unmask`.** `forensics unmask` asks for the key
   each time, so an AI client cannot find it in a file. It stays out of MCP. This replaces
   the earlier rule that no endpoint may do it.
3. **The `wiremind-ui` repository is changed in step 3**, so the UI keeps working when keys
   are required.
