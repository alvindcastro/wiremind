# MCP And Network Technology

How the Model Context Protocol (MCP) and network tooling work together, and
what that means for Wiremind. Read it before designing an MCP tool, exposing an
MCP endpoint, or connecting Wiremind to someone else's MCP server.

> **Status, 2026-12-24:** Wiremind has no MCP server or client. Every Wiremind
> tool named here is a proposal. For what the system does today, see
> [ARCHITECTURE.md](ARCHITECTURE.md).

Protocol details refer to MCP revision
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog).

---

## What MCP Adds

Network tools already have good interfaces: `tshark` filters, Zeek logs, SIEM
queries, REST APIs. MCP doesn't replace them. It gives an AI client one standard
way to find out which operations a tool offers, call them with typed arguments,
and read the results.

For an analyst, that means asking a question in plain language while the client
picks the queries. For us, it means writing one server instead of a separate
integration for each AI client.

```
Analyst ──► AI client ──► MCP server ──► Wiremind REST API ──► PostgreSQL
            (chooses      (typed tools,   (existing)            (evidence)
             the call)     small results)
```

### Where MCP does not help

| Work | Why not | Use instead |
|---|---|---|
| Per-packet parsing or filtering | Each call is a JSON-RPC round trip, usually followed by a model turn. | Go parser, BPF, Zeek, Suricata |
| Live capture loops | Capture must keep up with the link, with or without a model attached. | `forensics parse --input live` |
| Moving PCAPs or bulk records | Results land in the model's context. 100 flows from our 2024 exercise PCAP come to about 85 KB of JSON. | Shared storage, plus a job ID or path |
| Inline blocking | A model's answer is too slow and too variable to sit in the traffic path. | Firewall or IPS policy |
| Go-to-Python calls inside Wiremind | Both ends are ours and already share a REST contract. | [openapi.yaml](openapi.yaml) |

Rule of thumb: deterministic code handles packets, and MCP handles questions
about what that code found.

---

## MCP As Network Traffic

MCP is also a protocol that crosses networks, so the usual operational concerns
apply to it.

### Choosing a transport

| | [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) | [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) |
|---|---|---|
| Runs as | A subprocess of the client | A service with one endpoint, such as `/mcp` |
| Client traffic on the network | None | One HTTP POST per message |
| Credentials | From the environment | Per-request authorization |
| Best for | One analyst on one machine | A shared team service |
| Watch out for | Anything on `stdout` that isn't MCP breaks the connection | Origin checks, TLS, proxy timeouts |

The `stdout` rule matters here: `parse`, `worker` and `serve` all log to
`stdout` today. An MCP subcommand must log to `stderr`.

### Load balancers and proxies

The 2026-07-28 revision removed the `initialize` handshake and protocol-level
sessions. Each request carries its own protocol version and client capabilities,
so any replica can answer it.

- **Routing without reading the body.** Clients must send
  `MCP-Protocol-Version` and `Mcp-Method` headers, plus `Mcp-Name` for calls
  such as `tools/call`. A gateway can route or rate-limit on these. The server
  must still reject requests whose headers and body disagree.
- **Older clients.** Earlier revisions may use an `Mcp-Session-Id`, which needs
  session affinity or a server running in stateless mode.
- **Streaming.** A reply may be plain JSON or a Server-Sent Events stream. For
  streams, send `X-Accel-Buffering: no` so nginx-style proxies don't buffer
  them.
- **Idle timeouts.** nginx closes a proxied connection after
  [60 seconds without data](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout)
  by default. Send periodic keep-alive comments on long streams.
- **Broken streams.** They can't be resumed: the client sends a new request.
  That is harmless for reads, but a write such as submitting a PCAP needs
  protection against running twice.
- **Slow work.** Return a job ID and let the client poll, as `POST /api/v1/jobs`
  already does. The optional
  [Tasks extension](https://modelcontextprotocol.io/extensions/tasks/overview)
  standardizes this, but not every client supports it.

### Origin checks and DNS rebinding

A web page can try to reach a service on your own machine by pointing its domain
at `127.0.0.1`. The specification therefore requires HTTP servers to validate
the `Origin` header and answer `403` when it is invalid. Local servers should
bind to `127.0.0.1` only.

Three facts matter before `/mcp` shares the existing API server:

- Since 2026-12-24, `corsMiddleware` answers `403` to unknown origins and to public
  host names. `/mcp` must sit behind it, and `"*"` must not be used with `/mcp`.
- Since 2026-12-24, the API and every Compose port are open to the local machine
  only. An HTTP MCP endpoint must keep that default until it has authentication.
- The Go SDK's built-in guard only covers requests that arrive on a loopback
  address. Inside a container they don't, so our own check has to cover them.

### TLS and authorization

- Use TLS for anything beyond loopback. Tool results contain evidence.
- Authorization is optional in MCP, but HTTP servers that support it should
  follow the specification's
  [OAuth 2.1 profile](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
  A static API key can work with clients that let you set headers, but it isn't
  that profile.
- Never accept a token issued for another service or pass a client's token on to
  a downstream API. The specification forbids both.
- Wiremind has no API authentication yet. API keys, JWT and roles are planned in
  [PHASE9.md](PHASE9.md). Until then, an MCP server should stay on stdio.

### Trace context

MCP reserves `traceparent`, `tracestate` and `baggage` in each request's `_meta`
for W3C trace context. Because this lives in the message, it works over stdio
too.

Wiremind already carries trace context through HTTP headers and Redis jobs. An
MCP handler would read the same keys from `_meta`, pass them to
`observability.ExtractTraceContext`, and forward them on its API call. One trace
could then run from the analyst's question to the database query.

Keep the existing label rule from [NICE_TO_KNOW.md](NICE_TO_KNOW.md): a tool name
is a safe metric label, but IPs, domains, job IDs and tool arguments are not.

### What MCP looks like in a capture

We checked this by running the current parser over a synthetic capture of MCP
traffic.

| Traffic | What Wiremind records today |
|---|---|
| stdio | Nothing. It never reaches the network, though the server's own outbound calls may. |
| Plain HTTP on a recognized port, such as 8080 | Method, path, body sizes and all headers, including `Mcp-Method`, `Mcp-Name` and the full `Authorization` value |
| Plain HTTP on another port, such as 8765 | The response only. The request is lost, because HTTP requests are recognized by destination port. |
| HTTPS | Flow sizes and timing, plus the server name, cipher suites and TLS versions from the ClientHello |

Limits to keep in mind:

- HTTP bodies are measured, then discarded. We can see that `search_flows` was
  called, but not its arguments or its result.
- We can't read tool names inside TLS, and a server name alone doesn't prove a
  connection is MCP.
- **Keep-alives can look like command-and-control.** Packets every 15 seconds are
  flagged `is_beacon=true` when the capture holds only one direction of an idle
  stream. Treat a beacon flag on a known MCP endpoint as something to check.
- **The reverse also happens.** With replies or the connection setup in the
  capture, the same regular traffic is not flagged, because the rule measures
  gaps between all packets in the flow. No beacon flag does not mean no beacon.

Useful future rules could flag `Mcp-Method` headers sent to an unexpected host,
or bearer tokens sent over plain HTTP. Neither exists or is on the roadmap.

---

## Pairing MCP With Network Technology

The third-party servers below are examples, not endorsements. We read their
documentation but haven't run them. Treat any local server you install as
[untrusted code](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security)
with exactly the access you give it.

### PCAP, tshark and Wireshark

- **Expose:** capture summary, filtered packet list, one decoded stream.
- **Risk:** reads can leak credentials and personal data from payloads. Accepting
  arbitrary paths or URLs lets a caller reach files and hosts they shouldn't.
- **Wiremind:** PCAP and PCAPNG parsing exists. A Wireshark plugin (N10) and
  payload masking (N9) are in [NICE_TO_HAVE.md](NICE_TO_HAVE.md).
- **Examples:** [mcpcap](https://github.com/mcpcap/mcpcap) and
  [network-forensics-mcp-server](https://github.com/jus1-c/network-forensics-mcp-server).
  They go deeper into packets. Wiremind's strength is stored, enriched evidence.

### Zeek

- **Expose:** search by log type, follow a connection UID across logs.
- **Risk:** low for log reads. Changing scripts or sensor settings is a write
  that can blind your monitoring.
- **Wiremind:** log ingestion is planned in Phase 10.
- **Example:** [zeek-mcp](https://registry.npmjs.org/zeek-mcp) reads Zeek and
  Suricata logs. Its optional TheHive and MISP tools do write.

### Suricata

- **Expose:** alerts by signature, host or time, with the matching flow.
- **Risk:** low for alerts. Rule edits are high risk, above all in inline mode,
  where a bad rule drops real traffic.
- **Wiremind:** EVE JSON ingestion is planned in Phase 10.
- **Example:** [SuricataMCP](https://github.com/Medinios/SuricataMCP) returns
  alerts from a PCAP file.

### NetFlow and VPC flow logs

- **Expose:** top talkers, traffic between two hosts, accepted versus rejected.
- **Risk:** reads are safe but can be large and costly, so require a time range.
- **Wiremind:** a VPC flow log adapter is planned in Phase 10. NetFlow is not on
  the roadmap. Neither source has payloads, so DNS, TLS, HTTP and entropy
  findings won't be available.
- **Example:** the
  [AWS Core Network server](https://github.com/awslabs/mcp/tree/main/src/aws-network-mcp-server)
  reads VPC, Transit Gateway and Network Firewall flow logs.

### DNS

- **Expose:** queries by domain or client, failed lookups, answers seen at
  capture time.
- **Risk:** a live lookup is not a neutral read. It can alert whoever runs the
  domain, and today's answer may differ from the captured one. Record changes
  are high-risk writes.
- **Wiremind:** DNS events exist. Keep tools on captured data and don't resolve
  names during an investigation.

### Threat intelligence

- **Expose:** reputation for one indicator, with its source and age.
- **Risk:** every lookup tells a third party what you are investigating.
  Submitting files or URLs, or reporting an IP, is a write and may be hard to
  undo.
- **Wiremind:** VirusTotal and AbuseIPDB lookups already run during enrichment
  when API keys are set. An MCP tool should return those stored results first.
- **Examples:** [mcp-virustotal](https://github.com/w0h1v/mcp-virustotal), an
  independent project, and
  [Google's security servers](https://github.com/google/mcp-security). The
  VirusTotal URL report submits a scan when nothing is cached, so check whether
  a "read" tool can write.

### SIEM

- **Expose:** saved searches, alert details, events for one host and time window.
- **Risk:** free-form queries can be expensive and reach unrelated data. Closing
  alerts or editing rules is a write.
- **Wiremind:** export to Splunk, Elastic and Sentinel is a backlog item (N11).
- **Examples:**
  [Splunk's MCP server](https://help.splunk.com/en/splunk-cloud-platform/mcp-server-for-splunk-platform)
  has role-based access control. Elastic's
  [original server](https://github.com/elastic/mcp-server-elasticsearch) is
  deprecated in favor of its Agent Builder endpoint.

### Firewalls and network controllers

- **Expose:** current rules, path between two hosts, device and address records.
- **Risk:** the highest here. A wrong change can cause an outage or cut off the
  people who would fix it. Keep reads and writes in separate servers with
  separate credentials.
- **Wiremind:** no integration exists or is planned. Wiremind should recommend a
  change, not make it.
- **Example:** the
  [NetBox server](https://github.com/netboxlabs/netbox-mcp-server) is read-only
  and useful for answering "what is this IP?"

### Prometheus, Grafana and Jaeger

- **Expose:** metric queries, log search, trace summaries, alert state.
- **Risk:** low for reads, though logs and traces can name jobs and files.
  Dashboard and alert edits are writes.
- **Wiremind:** all three run in the Compose stack. They describe the health of
  Wiremind, not the evidence in a capture.
- **Examples:** [mcp-grafana](https://github.com/grafana/mcp-grafana) has a
  `--disable-write` option. Jaeger
  [includes an MCP endpoint](https://www.jaegertracing.io/docs/2.23/ai/mcp-server/)
  that its default all-in-one setup enables without authentication. Compose runs
  `jaegertracing/jaeger:latest` with no custom config, so check whether port
  16686 already serves one.

---

## Design Patterns For Network Evidence

1. **Scope every call to a job.** Take `job_id` as an explicit argument. MCP has
   no session to remember it, and mixing captures produces false conclusions.
   With authentication in place, check access on every call: an ID is not a
   permission.
2. **Summarize first.** Offer an overview, then a search, then one full record.
   Each step should help the model choose the next.
3. **Page and cap results.** MCP's own cursors cover lists such as `tools/list`,
   not tool results, so return our own `next_cursor` and total count. Say when a
   result was cut short, or the model will treat part of the data as all of it.
4. **Keep rows compact.** Return addresses, ports, protocol, bytes and flags.
   Leave full enrichment to `get_flow`.
5. **Carry provenance.** Include the job ID, flow ID, capture time, and which
   rule or feed produced each verdict. An analyst must be able to check a claim
   without trusting the model.
6. **Separate facts from judgments.** "40 packets, 15 s apart" is an
   observation. "Command and control" is an inference. Return them in different
   fields.
7. **Treat packet text as hostile.** Attackers choose domain names, SNI values,
   user agents, URLs and headers, and can hide instructions for the model in
   them. Return them as labelled data fields, limit their length, and never mix
   them into tool descriptions or guidance. Labelling reduces the risk but
   doesn't remove it, which is why the first tools should be read-only.
8. **Redact headers by default.** Mask `Authorization`, `Cookie`, `Set-Cookie`
   and API key headers on the server. Wiremind currently stores them in full.
9. **Keep evidence out of routing headers.** MCP can copy a tool argument into an
   HTTP header with `x-mcp-header`. Don't use it for IPs, domains or job IDs,
   because proxies commonly log headers.
10. **Put approval outside the model.** Any change to a network needs a named
    person to approve the exact change, enforced by the system that makes it.
    Tool annotations such as `readOnlyHint` are hints, not controls. Wiremind's
    delivery state can record an approval but doesn't enforce one, and no MCP
    tool should be able to set it.

---

## Worked Example (Proposed Tools)

None of these tools exist yet, and the values are invented.

**Question:** "Did anything in yesterday's capture look like command and
control?"

| Step | Proposed call | What comes back |
|---|---|---|
| 1 | `list_jobs(limit=5)` | Yesterday's completed job, `job-7f3a` |
| 2 | `capture_overview(job_id="job-7f3a")` | 194 flows, 1 beacon candidate, top hosts and domains |
| 3 | `search_flows(job_id="job-7f3a", beacon=true)` | One compact row: `10.0.0.5` to `198.51.100.7:443` |
| 4 | `investigate_host(job_id="job-7f3a", ip="10.0.0.5")` | The DNS lookup before the connection, its SNI, and other peers |
| 5 | `get_flow(job_id="job-7f3a", flow_id="...")` | Full timing, enrichment and feed results |

A step 3 result might look like this:

```json
{
  "job_id": "job-7f3a",
  "total": 1,
  "next_cursor": null,
  "flows": [
    {
      "flow_id": "10.0.0.5:49812-198.51.100.7:443-TCP",
      "first_seen": "2026-12-23T14:02:11Z",
      "packets": 212,
      "bytes": 48120,
      "observed": { "interval_s": 60.1, "jitter": 0.03 },
      "assessment": { "is_beacon": true, "rule": "jitter<=0.1" },
      "untrusted": { "sni": "updates.example.net" }
    }
  ]
}
```

**A good answer:** "One flow is consistent with beaconing: `10.0.0.5` contacted
`198.51.100.7` about every 60 seconds with 3% jitter. That is timing evidence
only. No threat feed matched, and software update checks can look the same.
Check which process on `10.0.0.5` opened the connection."

It cites the evidence, states what is missing, and suggests a check rather than a
block. If the analyst decides to block the address, that goes through the normal
change process, not through Wiremind.

---

## Before Building

These have to be true before the example can work:

- [x] Evidence is stored and filtered by job.
- [x] `/api/v1/threats` includes known-bad IP and domain matches.
- [x] HTTP events have a capture time.
- [ ] The API serves masked evidence. The masking itself is built and leaves out
      all HTTP headers.
- [x] Agent findings are stored and can be read through the API.
- [ ] For HTTP only: API authentication, `Origin` validation and TLS.

The phases are tracked in [MCP_ROADMAP.md](MCP_ROADMAP.md). Code changes follow
[TDD_RULES.md](TDD_RULES.md), and API changes start in
[openapi.yaml](openapi.yaml).
