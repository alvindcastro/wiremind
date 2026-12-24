# Diagrams

How Wiremind fits together, drawn in [Mermaid](https://mermaid.js.org/), which GitHub
renders on the page. Each drawing shows what the code does as of 2026-12-24. Planned work is
left out, and the text names any service that runs without being used yet.

| Question | Diagram |
|---|---|
| Who and what does Wiremind talk to? | [The surroundings](#the-surroundings) |
| What runs, and on which port? | [Containers](#containers) |
| Which Go package uses which? | [Go packages](#go-packages) |
| How does a capture become evidence? | [From packets to evidence](#from-packets-to-evidence) |
| What happens when I submit a job? | [A queued job](#a-queued-job) and [Job status](#job-status) |
| What do the agents do? | [The agents](#the-agents) |
| How does an AI client read evidence? | [Masked evidence](#masked-evidence) and [Looking up a token](#looking-up-a-token) |
| Why was my request refused? | [Request checks](#request-checks) |
| What is in the database? | [Database](#database) |
| Where do metrics, logs, and traces go? | [Monitoring](#monitoring) |

## The Surroundings

Everything inside the box runs on your own machine. The dotted line to the threat intel
services is only used when their API keys are set, and Compose doesn't pass those keys to the
containers today.

```mermaid
flowchart TB
  capture[/"Capture file, live<br/>interface, or pipe"/]
  analyst(["Analyst"])

  subgraph machine["Your machine"]
    wiremind["Wiremind"]
    mcp["forensics mcp"]
    client["AI client, such<br/>as Claude Code"]
  end

  intel["VirusTotal and<br/>AbuseIPDB"]
  model["Model provider"]

  capture --> wiremind
  analyst -->|"command line,<br/>API, or web UI"| wiremind
  analyst -->|"questions"| client
  client -->|"tool calls"| mcp
  mcp -->|"masked endpoints"| wiremind
  client -->|"masked evidence"| model
  wiremind -.->|"public addresses<br/>and all names"| intel
```

## Containers

This is the core of `docker-compose.yaml`. The numbers are ports on your own machine, and the
monitoring services have [their own drawing](#monitoring). ChromaDB, n8n, and Pyroscope start
with the rest, but nothing in this repository sends them anything yet.

```mermaid
flowchart TB
  browser(["Browser"])
  tools(["curl, scripts,<br/>forensics mcp"])

  ui["wiremind-ui<br/>port 3001"]
  api["forensics<br/>the API, port 8765"]
  agents["agents<br/>runs once, then exits"]
  redis[("redis<br/>port 6379")]
  worker["worker"]
  postgres[("postgres<br/>port 5432")]

  browser --> ui
  ui -->|"passes on /api/"| api
  tools --> api
  agents -->|"reads evidence"| api
  api -->|"adds jobs"| redis
  redis -->|"next job"| worker
  api <--> postgres
  worker -->|"saves evidence"| postgres
```

`POSTGRES_HOST_PORT` changes the Postgres port on your machine if 5432 is taken.

## Go Packages

An arrow means "imports". `config`, `internal/models`, and `internal/observability` are left
out because nearly everything uses them, and so is `cmd/forensics`, which starts all the rest.

```mermaid
flowchart TB
  subgraph evidence["Capture to evidence"]
    output["output"] --> parser["parser"]
    enrichment["enrichment"] --> parser
    parser --> input["input"]
  end

  subgraph serving["Serving evidence"]
    api["api"] --> queue["queue"]
    api --> store["store"]
    api --> masking["masking"]
    api --> apikey["apikey"]
    store --> masking
    store --> apikey
  end

  output --> store
  mcpserver["mcpserver<br/>imports none of them"]
```

`mcpserver` stands alone on purpose. It can only ask the API over HTTP, so it never holds the
masking key or raw evidence.

## From Packets To Evidence

`forensics parse` and the worker run the same steps. The difference is who starts them, and
that the worker takes its captures from the queue.

```mermaid
flowchart TB
  parse["forensics parse"] --> source
  queued["worker"] --> source
  source["Packet source<br/>file, interface, pipe"]

  subgraph parsing["Parser"]
    direction LR
    flows["Flows and<br/>flow health"]
    events["DNS, TLS, HTTP,<br/>and ICMP events"]
  end

  subgraph enriching["Enrichment"]
    direction LR
    indicator["Each address and name:<br/>GeoIP, IOC feeds,<br/>threat intel, verdict"]
    perflow["Each flow:<br/>payload entropy,<br/>beacon timing"]
  end

  source --> parsing
  parsing --> enriching
  parsing --> files["JSON files"]
  enriching --> files
  enriching --> postgres[("PostgreSQL")]
  postgres --> api["API"]
```

The worker reads files only. Live interfaces and pipes work with `forensics parse`, and the
API's `/capture/start` endpoint records a request without capturing anything.

## A Queued Job

The reply to the submission comes back before any parsing starts, so the caller has to follow
the job with the stream or by asking again.

```mermaid
%%{init: {"sequence": {"actorMargin": 20, "width": 120}}}%%
sequenceDiagram
  actor caller as Analyst or script
  participant api as API
  participant db as PostgreSQL
  participant redis as Redis
  participant worker as Worker

  caller->>api: POST /api/v1/jobs
  api->>api: Check the folders
  api->>db: Save the job as pending
  api->>redis: LPUSH wiremind:jobs
  api-->>caller: job_id, status pending

  redis-->>worker: BRPOP hands over the job
  worker->>db: Processing
  worker->>worker: Check the folders again
  worker->>worker: Parse and enrich
  worker->>db: Save the evidence
  worker->>db: Completed or failed

  caller->>api: GET /api/v1/jobs/{id}/stream
  loop Every 2 seconds until done
    api->>db: Read the job
    api-->>caller: Status event
  end
```

## Job Status

`parse` stores its run as a job once the work is over, so that job is never seen as pending.

```mermaid
stateDiagram-v2
  [*] --> pending: POST /api/v1/jobs
  [*] --> processing: parse --async, when a worker takes it
  [*] --> completed: parse, evidence saved
  [*] --> failed: parse, evidence not saved
  pending --> processing: a worker takes it
  processing --> completed: evidence saved
  processing --> failed: any step fails
  completed --> [*]
  failed --> [*]
```

Nothing retries a failed job. Redis forgets a job as soon as a worker takes it, so if that
worker crashes, the job stays at `processing` until someone submits the capture again. The fix
is the P0 item in [REPO_HOUSEKEEPING.md](REPO_HOUSEKEEPING.md).

## The Agents

The specialists run one after another in a fixed order. They follow written rules, and none of
them calls an AI model today.

```mermaid
flowchart TB
  start["python -m wiremind.main"] --> fetch["Fetch flows from the API"]
  fetch --> specialists

  subgraph specialists["Specialists, in this order"]
    direction LR
    dns["DNS"] --> tls["TLS"] --> http["HTTP"] --> lateral["Lateral<br/>movement"] --> beacon["Beaconing"]
  end

  specialists -->|"findings"| correlation["Correlation<br/>builds the attack chain"]
  correlation --> reporting["Reporting<br/>writes the summary"]
  reporting --> job{"Given a job ID?"}
  job -->|"yes"| save["Findings saved<br/>with the job"]
  job -->|"no"| log["Findings only<br/>in the log"]
```

Without `--job-id` or `WIREMIND_JOB_ID`, the agents read evidence from every job at once. That
is also what the `agents` container does when Compose starts it.

## Masked Evidence

Masking happens in the API, before anything reaches the MCP server or the AI client. The
key in the drawing is the masking key, which never leaves this machine. See
[MASKING.md](MASKING.md) for what is replaced.

```mermaid
%%{init: {"sequence": {"actorMargin": 20, "width": 120}}}%%
sequenceDiagram
  participant model as Model provider
  participant client as AI client
  participant mcp as forensics mcp
  participant api as API
  participant db as PostgreSQL

  model-->>client: Asks for a tool
  client->>mcp: Tool call
  mcp->>api: GET /api/v1/masked/...
  api->>db: Read evidence and key
  db-->>api: Raw evidence
  Note over api: Swaps values<br/>for tokens
  api-->>mcp: Masked JSON
  mcp-->>client: Masked JSON
  client->>model: Masked JSON
```

This path is safe, but it isn't the only one. An AI client that can run shell commands could
call the raw endpoints itself while API keys are optional.
[M6_PLAN.md](M6_PLAN.md) covers how that gets closed.

## Looking Up A Token

Turning a token back into its value is for people, so it's a command in a terminal and never
an MCP tool. This is the version that goes through the API. Someone with database access can
run it without `--api-url`, and the lookup is recorded either way.

```mermaid
%%{init: {"sequence": {"actorMargin": 20, "width": 120}}}%%
sequenceDiagram
  actor person as Person at a terminal
  participant cmd as forensics unmask
  participant api as API
  participant db as PostgreSQL

  person->>cmd: Job ID and token
  cmd->>person: Asks for the API key
  person->>cmd: Types the key
  cmd->>api: POST /api/v1/jobs/{id}/unmask
  api->>db: Check that the key has unmask
  api->>db: Record the job, token, time, and key name
  api->>db: Read the evidence and the masking key
  api->>api: Mask it again and match the token
  api-->>cmd: Real value
  cmd-->>person: Real value
```

## Request Checks

Every API request goes through these checks in this order. A key that is sent always counts,
even while keys are optional.

```mermaid
flowchart TB
  request["Request"] --> site{"Host and website<br/>allowed?"}
  site -->|"yes"| open{"Open page?"}
  site -->|"no"| r403site["403"]
  open -->|"no"| url{"API key in<br/>the URL?"}
  open -->|"yes"| answeropen["Answered"]
  url -->|"no"| sent{"Key in the<br/>header?"}
  url -->|"yes"| r400["400, revoke<br/>that key"]
  sent -->|"yes"| valid{"Key valid?"}
  sent -->|"no"| needed{"Key needed?"}
  needed -->|"yes"| r401none["401"]
  needed -->|"no"| answernokey["Answered"]
  valid -->|"yes"| permission{"Permission for<br/>this endpoint?"}
  valid -->|"no"| r401bad["401"]
  valid -->|"cannot check"| r503["503"]
  permission -->|"yes"| answerkey["Answered"]
  permission -->|"no"| r403key["403"]
```

- The open pages are `/health`, `/metrics`, `/docs`, and `/openapi.yaml`.
- A key is needed when `API_KEYS_REQUIRED` is on, and always for a token lookup.
- A key is not valid when it's unknown, revoked, or expired. The answer is `503` when the
  database can't be reached to check it.
- The permission for each endpoint is `x-permission` in [openapi.yaml](openapi.yaml).

## Database

These are the tables that hold a capture and what was done with it, with their main columns.
TLS, HTTP, and ICMP events are stored the same way as DNS events, so they aren't drawn.

```mermaid
erDiagram
  direction LR
  jobs ||--o{ enriched_flows : "job_id"
  jobs ||--o{ enriched_dns_events : "job_id"
  jobs ||--o{ analysis_runs : "job_id"
  jobs ||--o| delivery_states : "job_id"
  jobs ||--o{ delivery_attempts : "job_id"
  jobs ||--o{ token_lookups : "job_id"
  enriched_flows ||--|| flows : "job_id, flow_id"
  enriched_flows ||--o| flow_healths : "job_id, flow_id"
  enriched_dns_events ||--|| dns_events : "event_id"
  api_keys |o--o{ token_lookups : "key_name"

  jobs {
    string id PK
    string input_path
    string status
    int packet_count
    int flow_count
  }
  enriched_flows {
    string job_id
    string flow_id
    json src_threat
    json dst_threat
    float entropy_score
    bool is_beacon
  }
  flows {
    string job_id
    string flow_id
    string src_ip
    string dst_ip
    int dst_port
    string protocol
  }
  flow_healths {
    int retransmissions
    int rst_count
    bool blocked
  }
  enriched_dns_events {
    string job_id
    int event_id
    json domain_threats
  }
  dns_events {
    int id PK
    string flow_id
    json questions
    json answers
  }
  analysis_runs {
    string job_id PK
    string run_id PK
    string summary
    json attack_chain
    json findings
  }
  delivery_states {
    string job_id PK
    string status
  }
  delivery_attempts {
    int id PK
    string channel
    string status
  }
  token_lookups {
    int id PK
    string token
    string key_name
  }
  api_keys {
    string id PK
    string name
    bytes hash
    json permissions
  }
```

The lines are how the code joins the tables. Postgres doesn't enforce them, because foreign
keys are turned off on purpose (see [ARCHITECTURE.md](ARCHITECTURE.md)). A flow ID is built
from addresses and ports, so two captures can share one, and a flow is only identified by
`job_id` and `flow_id` together.

The other tables stand alone: `masking_keys`, `configs`, `ioc_entries`, and `capture_jobs`,
plus `entities` and `entity_observations`, which nothing writes to yet.

## Monitoring

```mermaid
flowchart LR
  subgraph services["Wiremind"]
    api["forensics"]
    worker["worker"]
    agents["agents"]
  end

  cadvisor["cadvisor<br/>port 8080"] -->|"container CPU<br/>and memory"| prometheus["prometheus<br/>port 9091"]
  api -->|"/metrics"| prometheus
  worker -->|"/metrics"| prometheus
  services --->|"logs"| promtail["promtail"] --> loki["loki<br/>port 3100"]
  services --->|"traces"| jaeger["jaeger<br/>port 16686"]
  prometheus --> grafana["grafana<br/>port 3000"]
  loki --> grafana
```

The API and each worker count their own work, so Prometheus reads both. The worker's page is on
port 8766 inside the container network and isn't opened on your machine. It leaves out the
queue and delivery numbers, because only the API keeps those.

Alerts show up in Prometheus, and nothing sends them to a person yet.

## Changing A Diagram

Edit the Mermaid block and look at the result in the pull request, or in an editor with a
Mermaid preview. Leave the colours alone so the drawing works in GitHub's light and dark
themes, and put labels in quotes when they contain punctuation. If code and drawing disagree,
the code is right and the drawing needs fixing in the same change.
