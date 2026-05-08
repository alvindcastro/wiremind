# Observability SLOs

This file defines the first O2 service-level objectives for local and
production-like Wiremind runs. These are operator targets and alert thresholds;
they do not change the API contract.

## API Availability

Target: `GET /health` and the Prometheus `wiremind-api` scrape target are
available for 99.5% of five-minute windows.

Signals:
- `up{job="wiremind-api"}`
- `wiremind_api_requests_total`
- `wiremind_api_request_duration_seconds`

Initial alerts:
- `WiremindAPIDown`
- `WiremindHighAPIErrorRate`
- `WiremindHighAPILatency`

## Job Completion Success

Target: at least 95% of submitted jobs complete successfully in production-like
runs where input files are reachable and workers are active.

Signals:
- `wiremind_jobs_lifecycle_total{event="submitted"}`
- `wiremind_jobs_lifecycle_total{event="completed"}`
- `wiremind_jobs_lifecycle_total{event="failed"}`

Boundary: retry and dead-letter transition counters are defined as O2 metric
names, but real retry/dead-letter lifecycle increments remain deferred until
durable queue semantics land.

## Queue Latency

Target: the oldest pending job is younger than five minutes during normal local
and demo operation.

Signals:
- `wiremind_queue_depth`
- `wiremind_queue_oldest_job_age_seconds`
- `wiremind_queue_active_workers`
- `wiremind_queue_stale_workers`

Initial alerts:
- `WiremindNoActiveWorkers`
- `WiremindQueueBacklogOld`
- `WiremindDeadLetterJobsPresent`

## Parse Throughput

Target: parser throughput remains visible for every completed parse so operators
can compare packets, bytes, flows, protocol events, and duration across runs.

Signals:
- `wiremind_parser_packets_total`
- `wiremind_parser_bytes_total`
- `wiremind_parser_flows_total`
- `wiremind_parser_protocol_packets_total`
- `wiremind_parser_protocol_events_total`
- `wiremind_parser_duration_seconds`
- `wiremind_enrichment_duration_seconds`

## Agent And Report Latency

Target: AI agent and report latency dashboards exist as starter panels. O5 now
provides local Python finding, cost, RAG, quality, and calibration records; a
future Prometheus integration should export those records into dashboard panels.

Planned signals:
- `wiremind_ai_agent_duration_seconds`
- `wiremind_ai_findings_total`
- `wiremind_ai_budget_exhausted_total`

Boundary: these panels may be empty until the O5 Python records are wired into
Prometheus/Grafana.

## Delivery Completion

Target: delivery dashboards and SLO placeholders cover the O7 backend
delivery/HITL state contract so future n8n workflow assets and real connectors
have named panels and alert ownership.

Signals:
- `wiremind_delivery_attempts_total`
- `wiremind_delivery_duration_seconds`
- `wiremind_delivery_hitl_pending`
- `wiremind_delivery_failures_total`
- `wiremind_delivery_hitl_decisions_total`

Boundary: these panels may be empty until a source-controlled n8n workflow and
real delivery connectors call the O7 backend delivery API.
