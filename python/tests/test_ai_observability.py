import pytest

from wiremind.ai_observability import (
    AgentTraceRecorder,
    BudgetLedger,
    CostMetricsRecorder,
    ConfidenceCalibrationEvaluator,
    EvidenceRef,
    FindingQualityEvaluator,
    FindingSeverity,
    MITRERef,
    RAGEvaluator,
    ToolTraceSummary,
    normalize_finding,
)
from wiremind.tools.base import ToolRegistry
from wiremind.tools.core import CoreTools, SearchQuery
from wiremind.client import WiremindClient


def test_normalize_finding_adds_o5_envelope_fields():
    finding = normalize_finding(
        {
            "agent": "DNSAgent",
            "type": "DNS_DGA_SUSPICION",
            "severity": "HIGH",
            "confidence": 0.7,
            "description": "Long query string detected",
            "mitre_attack_id": "T1071.004",
        },
        run_id="run-1",
        job_id="job-1",
        trace_id="trace-1",
        evidence_refs=[EvidenceRef(kind="dns", ref="dns:0", summary="query length > 30")],
        mitre_refs=[MITRERef(technique_id="T1071.004", tactic="command-and-control")],
        tool_trace=ToolTraceSummary(tool_calls=1, warnings=["nested_shape:ok"]),
        critique_status="not_run",
        finding_index=3,
    )

    assert finding["trace_id"] == "trace-1"
    assert finding["run_id"] == "run-1"
    assert finding["job_id"] == "job-1"
    assert finding["agent"] == "DNSAgent"
    assert finding["finding_id"] == "run-1:DNSAgent:DNS_DGA_SUSPICION:3"
    assert finding["severity"] == FindingSeverity.HIGH.value
    assert finding["raw_confidence"] == 0.7
    assert finding["confidence"] == 0.7
    assert finding["calibrated_confidence"] is None
    assert finding["evidence_refs"][0]["ref"] == "dns:0"
    assert finding["mitre_refs"][0]["technique_id"] == "T1071.004"
    assert finding["tool_trace"]["tool_calls"] == 1
    assert finding["critique_status"] == "not_run"


def test_confidence_calibration_metrics_use_calibrated_score_without_losing_raw():
    findings = [
        normalize_finding(
            {
                "agent": "BeaconingAgent",
                "type": "C2_BEACONING",
                "severity": "HIGH",
                "confidence": 0.9,
                "calibrated_confidence": 0.8,
                "description": "Beaconing detected",
            },
            run_id="run-1",
            finding_index=0,
        ),
        normalize_finding(
            {
                "agent": "DNSAgent",
                "type": "DNS_NXDOMAIN",
                "severity": "MEDIUM",
                "confidence": 0.7,
                "calibrated_confidence": 0.4,
                "description": "NXDOMAIN spike",
            },
            run_id="run-1",
            finding_index=1,
        ),
    ]

    metrics = ConfidenceCalibrationEvaluator().evaluate(
        findings,
        truth={"run-1:BeaconingAgent:C2_BEACONING:0": True, "run-1:DNSAgent:DNS_NXDOMAIN:1": False},
        buckets=2,
    )

    assert findings[0]["raw_confidence"] == 0.9
    assert findings[0]["calibrated_confidence"] == 0.8
    assert metrics.brier_score == pytest.approx(((0.8 - 1.0) ** 2 + (0.4 - 0.0) ** 2) / 2)
    assert metrics.expected_calibration_error >= 0.0


def test_agent_trace_recorder_events_are_ordered_and_redacted():
    events = []
    recorder = AgentTraceRecorder(
        run_id="run-1",
        job_id="job-1",
        trace_id="trace-1",
        agent="DNSAgent",
        sink=events,
    )

    recorder.reason("checking DNS anomalies", {"pcap_path": "/root/data/customer/case.pcap"})
    recorder.tool_call("search_flows", allowed=True, latency_ms=12.5, result_size=2)
    recorder.observation("fetched DNS records", {"payload": "raw-packet-bytes", "count": 4})
    recorder.decision("emit finding")
    recorder.finding_emitted("finding-1")
    recorder.error("RuntimeError", "secret token abc")
    recorder.budget_exhausted("claude", "expensive-model", "critique", estimated_cost=5.0, remaining_budget=1.0)

    assert [event["sequence"] for event in events] == list(range(1, 8))
    assert {event["event"] for event in events} == {
        "reason",
        "tool_call",
        "observation",
        "decision",
        "finding_emitted",
        "error",
        "budget_exhausted",
    }
    rendered = str(events)
    assert "/root/data/customer/case.pcap" not in rendered
    assert "raw-packet-bytes" not in rendered
    assert "secret token abc" not in rendered


@pytest.mark.asyncio
async def test_tool_observability_records_validation_latency_result_size_and_nested_shape(mocker):
    client = mocker.MagicMock(spec=WiremindClient)
    client.get_flows = mocker.AsyncMock(return_value=[
        {"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8", "dst_port": 53}
    ])
    tools = CoreTools(client)
    events = []
    recorder = AgentTraceRecorder(run_id="run-1", agent="ToolAgent", sink=events)

    result = await tools.search_flows(SearchQuery(ip="10.0.0.1"), trace_recorder=recorder)

    assert len(result) == 1
    event = [event for event in events if event["event"] == "tool_call"][0]
    assert event["tool_name"] == "search_flows"
    assert event["allowed"] is True
    assert event["result_size"] == 1
    assert event["latency_ms"] >= 0
    assert event["nested_shape_warnings"] == ["flow_missing_wrapper"]

    with pytest.raises(ValueError):
        await tools.search_flows({"ip": "10.0.0.1"}, trace_recorder=recorder)

    validation_event = events[-1]
    assert validation_event["event"] == "tool_call"
    assert validation_event["argument_validation"] == "failed"
    assert validation_event["api_error_class"] == "validation_error"


@pytest.mark.asyncio
async def test_tool_registry_denies_unknown_tools_with_observable_event(mocker):
    registry = ToolRegistry()
    events = []
    recorder = AgentTraceRecorder(run_id="run-1", agent="ToolAgent", sink=events)

    with pytest.raises(KeyError):
        await registry.call_tool("unknown_tool", trace_recorder=recorder)

    assert events[-1]["event"] == "tool_call"
    assert events[-1]["tool_name"] == "unknown_tool"
    assert events[-1]["allowed"] is False


def test_finding_quality_eval_metrics_are_local_and_deterministic():
    predicted = [
        {
            "finding_id": "f-1",
            "type": "DNS_DGA_SUSPICION",
            "severity": "HIGH",
            "evidence_refs": [{"ref": "dns:1"}],
            "mitre_refs": [{"technique_id": "T1071.004"}],
            "suppressed": False,
        },
        {
            "finding_id": "f-1-duplicate",
            "type": "DNS_DGA_SUSPICION",
            "severity": "HIGH",
            "evidence_refs": [{"ref": "dns:1"}],
            "mitre_refs": [{"technique_id": "T1071.004"}],
            "suppressed": False,
        },
        {
            "finding_id": "f-2",
            "type": "HTTP_CLI_AGENT",
            "severity": "LOW",
            "evidence_refs": [],
            "mitre_refs": [],
            "suppressed": True,
        },
    ]
    expected = [
        {
            "type": "DNS_DGA_SUSPICION",
            "severity": "HIGH",
            "evidence_refs": [{"ref": "dns:1"}],
            "mitre_refs": [{"technique_id": "T1071.004"}],
        },
        {
            "type": "TLS_WEAK_CIPHER",
            "severity": "HIGH",
            "evidence_refs": [{"ref": "tls:1"}],
            "mitre_refs": [{"technique_id": "T1573.001"}],
        },
    ]

    metrics = FindingQualityEvaluator().evaluate(predicted, expected)

    assert metrics.precision_by_type["DNS_DGA_SUSPICION"] == 1.0
    assert metrics.recall_by_type["TLS_WEAK_CIPHER"] == 0.0
    assert metrics.severity_correctness == pytest.approx(1 / 3)
    assert metrics.evidence_completeness == pytest.approx(2 / 3)
    assert metrics.mitre_mapping_correctness == pytest.approx(2 / 3)
    assert metrics.duplicate_finding_rate == pytest.approx(1 / 3)
    assert metrics.false_positive_suppression_impact == pytest.approx(1 / 3)


def test_rag_eval_metrics_cover_recall_mrr_empty_and_irrelevant_context():
    metrics = RAGEvaluator().evaluate(
        queries=[
            {
                "query_id": "q1",
                "expected_doc_ids": ["T1071.004"],
                "results": [
                    {"id": "T9999", "is_stale": True},
                    {"id": "T1071.004", "is_stale": False},
                ],
            },
            {"query_id": "q2", "expected_doc_ids": ["T1573.001"], "results": []},
        ],
        k=2,
    )

    assert metrics.recall_at_k == pytest.approx(0.5)
    assert metrics.mrr == pytest.approx(0.25)
    assert metrics.empty_store_behavior == 0.5
    assert metrics.stale_irrelevant_context_rate == pytest.approx(1 / 3)


def test_cost_budget_events_and_low_cardinality_metrics():
    metrics = CostMetricsRecorder()
    ledger = BudgetLedger(run_id="run-1", total_budget=1.0, metrics=metrics)

    planned = ledger.plan_call(
        agent="DNSAgent",
        provider="anthropic",
        model="claude-sonnet",
        model_tier="frontier",
        purpose="critique",
        prompt_tokens=100,
        completion_tokens=50,
        cached_tokens=10,
        estimated_cost=0.25,
        pricing_version="test-fixture-v1",
    )
    assert planned.budget_state == "reserved"

    reconciled = ledger.reconcile(planned.call_id, actual_cost=0.2)
    assert reconciled.budget_state == "reconciled"

    skipped = ledger.plan_call(
        agent="BeaconingAgent",
        provider="anthropic",
        model="claude-opus",
        model_tier="frontier",
        purpose="fallback",
        prompt_tokens=1000,
        completion_tokens=1000,
        cached_tokens=0,
        estimated_cost=5.0,
        pricing_version="test-fixture-v1",
        fallback_reason="quality_gate",
        retry_count=1,
        terminal_provider="anthropic",
        quality_delta=-0.2,
        cost_delta=5.0,
    )
    assert skipped.budget_state == "budget_exhausted"
    assert skipped.skipped_call_reason == "budget_exhausted"
    assert skipped.retry_count == 1
    assert skipped.terminal_provider == "anthropic"
    assert skipped.quality_delta == -0.2
    assert skipped.cost_delta == 5.0

    unknown = ledger.plan_call(
        agent="DNSAgent",
        provider="unknown",
        model="unknown-model",
        model_tier="unknown",
        purpose="summary",
        prompt_tokens=1,
        completion_tokens=1,
        cached_tokens=0,
        estimated_cost=0.01,
        pricing_version=None,
    )
    assert unknown.budget_state == "unknown_pricing"

    ledger.mark_incomplete_usage(planned.call_id)
    states = [event["state"] for event in ledger.budget_events]
    assert states == [
        "budget_available",
        "reserved",
        "reconciled",
        "budget_exhausted",
        "unknown_pricing",
        "incomplete_usage",
    ]

    snapshot = metrics.snapshot()
    labels = [record["labels"] for record in snapshot.values()]
    assert all("job_id" not in label_set for label_set in labels)
    assert snapshot["planned_calls"]["value"] == 3
    assert snapshot["executed_calls"]["value"] == 1
    assert snapshot["skipped_calls"]["value"] == 2
    assert snapshot["prompt_tokens"]["value"] == 1101
    assert snapshot["completion_tokens"]["value"] == 1051
    assert snapshot["cached_tokens"]["value"] == 10
    assert snapshot["estimated_spend"]["value"] == pytest.approx(5.26)
    assert snapshot["actual_spend"]["value"] == pytest.approx(0.2)
    assert snapshot["fallback_spend_delta"]["value"] == pytest.approx(5.0)
