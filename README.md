# wiremind

> Feed it packets. Get back answers.

Wiremind is a multi-agent AI network forensics pipeline. Drop in a PCAP — or point it at a live interface — and a team of specialized AI agents automatically investigates it, correlates findings across protocols, and produces a structured threat report.

---

## What it does

```
PCAP / live capture / pipe
         │
         ▼
  ┌─────────────────────────────────────────┐
  │  Go Parser  (gopacket)                  │
  │  ├── TCP/UDP flow tracker               │
  │  ├── DNS · TLS · HTTP · ICMP extractors │
  │  └── Flow health (retransmits/RST/ACK)  │
  └──────────────┬──────────────────────────┘
                 │
                 ▼
  ┌─────────────────────────────────────────┐
  │  Enrichment Pipeline  (Go)              │
  │  ├── GeoIP + ASN  (MaxMind GeoLite2)    │
  │  ├── IOC matching  (Feodo, URLhaus, etc)│
  │  ├── Threat intel  (VirusTotal, Abuse)  │
  │  ├── Payload entropy  (Shannon)         │
  │  └── Beacon detection  (jitter analysis)│
  └──────────────┬──────────────────────────┘
                 │  REST API  (:8765)
                 ▼
  ┌─────────────────────────────────────────┐
  │  AI Agent Orchestra  (LangGraph/Python) │
  │  ├── DNSAgent      random names·NXDOMAIN│
  │  ├── TLSAgent      weak ciphers · IOC   │
  │  ├── HTTPAgent     CLI agents · IOC     │
  │  ├── LateralAgent  SMB/RPC pivots       │
  │  └── BeaconAgent   C2 heartbeat stats   │
  │            │                            │
  │    correlation + report                 │
  └─────────────────────────────────────────┘
                 │
                 ▼
        Structured findings
        MITRE ATT&CK mapping
        Executive + technical report
```

### Real numbers from a 2024 malware PCAP exercise

| Metric | Value |
|---|---|
| Packets processed | 11,562 |
| Flows reconstructed | 194 |
| DNS events | 169 |
| TLS handshakes | 65 |
| HTTP events | 4 |
| ICMP events | 3 |
| AI findings generated | **17** |
| Analysis time (agents) | ~124 ms |

---

## Tech stack

| Layer | Technology | Why |
|---|---|---|
| Packet parsing | Go · gopacket | Speed, gopacket ecosystem, CGO-free for offline files |
| Enrichment | Go | GeoIP, IOC feeds, entropy, and beacon timing. Threat intel lookups run in parallel and are cached. |
| Persistence | PostgreSQL · GORM | Structured audit trail, queryable via REST |
| Job queue | Redis | Async PCAP processing, horizontal scale |
| Agent framework | LangGraph · Python | One stateful graph. The specialists run one after another. |
| LLM | Anthropic Claude (planned) | The agents use fixed rules today and call no model |
| Observability | Prometheus · Grafana · Jaeger · Loki | Full metrics/tracing/log stack |
| Workflow automation | n8n | Trigger, deliver, archive |
| Vector memory | ChromaDB (planned) | The container starts, but the agents do not use it yet |

---

## Project status

| Phase | Status | Description |
|---|---|---|
| **Phase 1** | ✅ | Go input adapters + PCAP parser |
| **Phase 2** | ✅ | Enrichment pipeline, PostgreSQL, REST API |
| **Phase 3** | ✅ | LangGraph AI agents (DNS · TLS · HTTP · Lateral · Beacon) |
| **Phase 4** | ✅ | Orchestrator, correlation, attack chain |
| **Phase 5** | ✅ | Report generation |
| **Phase 6** | 🚧 | n8n delivery (Slack · email · Jira) |
| **Phase 7** | 🚧 | ChromaDB vector memory: the container starts, but the agents do not use it yet |
| **Phase 8** | 🚧 | Productionization, observability, auth |
| **Phase 9** | 🚧 | [Security, performance, and delivery](docs/PHASE9.md): API keys, permissions, and request logging done; rate limits, retries, and delivery open |
| **Phase 10** | ⬜ | More input sources, such as S3, Zeek, and Kafka |
| **Phase 11** | 🚧 | [Frontend dashboard](docs/UI_PLAN_WS.md) in the separate `wiremind-ui` repo: evidence pages and API keys done, job management next |
| **Phase 12** | ⬜ | Calls to an AI model, cost limits, and learning from analysts |
| **MCP** | 🚧 | [MCP server](docs/MCP_ROADMAP.md): works for one person. M6, safe access for a second one, has steps 1 to 3 of 5 done |

For drawings of how it fits together, see [docs/DIAGRAMS.md](docs/DIAGRAMS.md).
For the full documentation index, start with [docs/README.md](docs/README.md).
For coding-agent context, start with [AGENTS.md](AGENTS.md).

## Documentation map

| Need | Start here |
|---|---|
| Full docs index | [docs/README.md](docs/README.md) |
| New contributor workflow | [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) |
| Common task recipes | [docs/HOWTOS.md](docs/HOWTOS.md) |
| Test commands and blockers | [docs/TESTING.md](docs/TESTING.md) |
| Runtime triage | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) and [docs/RUNBOOK.md](docs/RUNBOOK.md) |
| Non-obvious project invariants | [docs/NICE_TO_KNOW.md](docs/NICE_TO_KNOW.md) |
| Code smells and cleanup backlog | [docs/REPO_HOUSEKEEPING.md](docs/REPO_HOUSEKEEPING.md) |
| Feature backlog | [docs/NICE_TO_HAVE.md](docs/NICE_TO_HAVE.md) |
| Ask Claude about a capture | [docs/MCP_SERVER.md](docs/MCP_SERVER.md) |
| MCP plan and status | [docs/MCP_ROADMAP.md](docs/MCP_ROADMAP.md) |
| What an AI model may see | [docs/MASKING.md](docs/MASKING.md) |

---

## Quick start

**Full stack (recommended):**
```bash
git clone https://github.com/alvindcastro/wiremind
cd wiremind

# Passwords for Postgres, Redis, and Grafana. Compose does not start without them.
for name in DB REDIS GRAFANA; do echo "${name}_PASSWORD=$(openssl rand -hex 24)"; done >> .env
# No other key is required to start; see docs/RUNBOOK.md

# Download a PCAP (e.g. from malware-traffic-analysis.net)
mkdir -p data
cp /path/to/your.pcap data/sample.pcap

# Bring up all 15 services
docker compose up --build
```

**Submit a PCAP for analysis:**
```bash
# Async via job queue (recommended)
curl -X POST http://localhost:8765/api/v1/jobs \
  -H "Content-Type: application/json" \
  -d '{"input_path": "/root/data/sample.pcap", "output_path": "/root/output"}'

# Watch progress
curl http://localhost:8765/api/v1/jobs/<job_id>

# When it completes, run the agents on it and read their findings
docker compose run --rm agents python -m wiremind.main --job-id <job_id>
curl http://localhost:8765/api/v1/jobs/<job_id>/findings
```

**Query results:**
```bash
curl http://localhost:8765/api/v1/flows       # enriched flows with GeoIP/IOC/beacon data
curl http://localhost:8765/api/v1/dns         # DNS events
curl http://localhost:8765/api/v1/tls         # TLS handshakes
curl http://localhost:8765/api/v1/threats     # known-bad IPs and domains, and beacons
curl http://localhost:8765/api/v1/stats       # summary statistics
```

Add `?job_id=<job_id>` to see one capture. Without it, results cover every stored job.

> **Security:** the API asks for a key only if you
> [turn that on](docs/RUNBOOK.md#api-keys), and some services have no login. So
> every port is open to this machine only. Don't change that until
> [M6](docs/M6_PLAN.md) is done. If your containers are older than 2026-12-24, they still use
> a password that was public. [Change it](docs/RUNBOOK.md#passwords). The API also refuses requests from websites other than
> the Wiremind UI.

**API docs:**
```bash
open http://localhost:8765/docs          # Swagger UI (interactive)
curl http://localhost:8765/openapi.yaml  # raw OpenAPI 3.0.3 spec
```

**Observability:**

| UI | URL |
|---|---|
| Swagger UI | http://localhost:8765/docs |
| Grafana dashboards | http://localhost:3000 |
| Jaeger tracing | http://localhost:16686 |
| Pyroscope profiling | http://localhost:4040 |
| Prometheus | http://localhost:9091 |
| cAdvisor container metrics | http://localhost:8080 |
| n8n workflows | http://localhost:5678 |
| wiremind-ui (dev) | http://localhost:5173 |
| wiremind-ui (prod) | http://localhost:3001 |

See [RUNBOOK.md](docs/RUNBOOK.md) for the full step-by-step guide including data downloads, environment variables, and troubleshooting.

---

## How the AI agents work

Each specialist agent is a LangGraph node that fetches its data slice from the Go REST API, applies heuristic and IOC-based detection, then emits structured findings. The orchestrator runs all five agents in sequence, collects findings, runs correlation, and generates a final report.

```
DNS agent    →  Randomly generated domains (DGA)
                Encoded data in subdomains (tunneling)
                Failed lookups (NXDOMAIN)

TLS agent    →  Weak cipher suites (RC4)
                SNI hostnames matched against threat intel

HTTP agent   →  CLI user-agents (curl, python-requests)
                Request hosts matched against threat intel

Lateral      →  Internal hosts using SMB/RPC, once per pair (low severity)
Movement        Known-bad IPs at either end of a flow

Beaconing    →  Flows flagged is_beacon=true by Go jitter analysis
                Confidence inversely proportional to jitter coefficient
```

The Go enrichment engine does the heavy lifting — entropy calculation, beacon detection, IOC matching — before data ever reaches the Python agents. Agents apply rules and correlate the results. They call no AI model today.

---

## Ask Claude about a capture

`forensics mcp` connects Claude Code to your processed captures. It is read-only, and
addresses and names are replaced with tokens before they leave your machine:

```bash
go build ./cmd/forensics
docker compose exec forensics ./wiremind keys create --name claude --allow masked
claude mcp add wiremind -e WIREMIND_API_KEY=<key> -- "$PWD/forensics" mcp
```

When Claude mentions a token, look it up yourself in a separate terminal:

```bash
docker compose exec forensics ./wiremind unmask --job <job_id> ip-private-12928bea6ece
```

Claude Code also has a shell that can read raw evidence. Read
[MCP_SERVER.md](docs/MCP_SERVER.md) before using it on a sensitive capture.

---

## Architecture

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full package map, data flow, API field reference for agents, and a table of every fix applied during the initial bring-up.

---

## Supported input sources

| Source | Status | Command |
|---|---|---|
| PCAP file | ✅ | `parse --input file --file capture.pcap` |
| Live interface | ✅ | `parse --input live --interface eth0` |
| PCAPNG | ✅ | `parse --input pcapng --file capture.pcapng` |
| stdin / named pipe | ✅ | `tcpdump -w - \| parse --input pipe` |
| SSH remote | 🗓 | `parse --input ssh --host 10.0.0.5` |
| S3 / blob storage | 🗓 | `parse --input s3 --bucket s3://archive/` |
| Zeek / Suricata logs | 🗓 | `parse --input zeek --path /var/log/zeek/` |
| Kafka stream | 🗓 | `parse --input kafka --broker kafka:9092` |
| VPC Flow Logs | 🗓 | `parse --input vpc-flows --provider aws` |

---

## License

MIT
