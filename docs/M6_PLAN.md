# M6 Plan - API Keys

Status on 2026-12-24: steps 1 and 2 are done. Step 3, the UI, is next. Until step 4 is done:

- Keys work but are optional, so a program that sends none can still read raw evidence.
- So keep every port on one machine, and don't let a second person connect yet.
- Leave `API_KEYS_REQUIRED` off, because the UI cannot send a key until step 3.
- A database created before step 2 keeps its old public password until you
  [change it](RUNBOOK.md#passwords).

**Goal:** a second person can use Wiremind safely, and an AI client can be given access
that never shows it a real address or name.

**Not in M6:** user accounts with passwords, single sign-on, rate limits, and Vault. They
stay in [PHASE9.md](PHASE9.md).

## What Was Open Before Step 1

Checked on 2026-12-24. Step 1 added the keys for the first gap, and step 2 closed the other two.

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
2. **`fix/side-doors`** (done) - Postgres, Redis, and Grafana passwords come from `.env`, with no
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

**Passwords.** Compose reads `DB_PASSWORD`, `REDIS_PASSWORD`, and `GRAFANA_PASSWORD` from
`.env` and stops when one is missing. `config/config.yaml` has no password either. The
[runbook](RUNBOOK.md#passwords) has the steps for a database that already exists.

**Folders for jobs.** A queued job may read from `data` and write to `output`, plus any
folder in `job_input_dirs` and `job_output_dirs`. The rules are in `internal/queue/folders.go`:

- `..` and links are followed before the comparison. A link to something missing is refused,
  because it could be created later.
- The API answers `400`, and the worker checks again before it opens anything.
- The message is the same whether or not the file exists, so it says nothing about other
  folders.
- `forensics parse` stays unrestricted. With `--async`, the paths are checked before the job
  is queued. The worker can't tell who queued a job, so it treats them all alike.

**Tested** in a separate Podman stack that was created with the old password:

| Check | Result |
|---|---|
| After the runbook steps | Postgres and Grafana refuse the old password, and Redis refuses a client without one |
| Data stored before the change | Still there |
| Runbook step 2 skipped | The API starts without a database, and `/health` says `degraded` |
| Paths outside the folders, sent to the API | `400` |
| The same put straight into Redis, one through a link | Job failed, nothing written |
| 2024 exercise capture | 11,562 packets and 194 flows, as before |

## Step 3 In Detail

Nothing here is built yet. These notes come from reading the UI code on 2026-12-24.

- Every page gets its data through `src/api/client.ts`, so the key can be added in one place.
  `openapi-fetch` calls a function before each request (`onRequest`) that can set the
  `Authorization` header.
- Keep the key in `sessionStorage`, which the browser clears when the tab closes.
- **A refused request is easy to miss today.** The API answers in plain text. The Flows and
  Threats pages expect an error object, so they show "Error loading flows:" with no reason.
  The HTTP and ICMP pages ignore errors and show an empty table, which looks like a clean
  capture. Fix this on every page, not only for `401`.
- On `401`, ask for the key again. On `403`, say which permission is missing. Neither should be
  retried, and React Query tries three more times by default.
- The generated types are older than the keys. Regenerate them from `docs/openapi.yaml` first,
  and expect type errors.
- The planned job page can't use the browser's `EventSource` for live status, because it can't
  send a header and the API refuses keys in a URL. Read the stream with `fetch` instead.
- The checks on GitHub in that repository only install the packages. Turn on the type check,
  the build, and the tests as part of this step.

**Tests to write first**

- A request carries the key once one is entered, and none before that.
- `401` brings back the question for the key. `403` shows the reason.
- No page shows an empty table after a failed request.
- The key is not in the URL or in `localStorage`.

## Done When

- [x] With keys required and none sent, every endpoint except the four open ones answers `401`. With the wrong
      permission it answers `403`.
- [x] A `masked` key cannot get a real address or name from any endpoint, checked on the
      2024 exercise capture.
- [x] A revoked or expired key stops working on the next request.
- [x] No key appears in the logs. Traces and Sentry record no headers.
- [x] The default passwords no longer open Postgres, Redis, or Grafana. An older database
      needs the runbook steps first.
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
