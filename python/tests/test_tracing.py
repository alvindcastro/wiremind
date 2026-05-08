import pytest

from wiremind.agents.orchestrator import Orchestrator
from wiremind.agents.reporting import SummaryGenerator
from wiremind.client import WiremindClient
from wiremind.knowledge.vectorstore import VectorStoreManager
from wiremind.tracing import (
    configure_in_memory_tracing,
    configure_tracing,
    finished_spans,
    reset_tracing,
)


def span_named(name):
    return [span for span in finished_spans() if span.name == name]


def test_configure_tracing_disabled_is_noop():
    reset_tracing()
    configure_tracing(enabled=False, service_name="wiremind-python-test")
    assert finished_spans() == []


def test_rag_lookup_records_span_without_query_text():
    reset_tracing()
    configure_in_memory_tracing(service_name="wiremind-python-test")
    manager = VectorStoreManager(persist_directory="python/data/test_chroma")
    manager.reset_collection("mitre_attack")
    manager.add_documents("mitre_attack", ["Technique DNS tunneling T1071.004"])

    results = manager.query("mitre_attack", "secret customer DNS", k=1)

    assert len(results) == 1
    spans = span_named("rag_lookup")
    assert len(spans) == 1
    attrs = dict(spans[0].attributes)
    assert attrs["collection.name"] == "mitre_attack"
    assert attrs["result.count"] == 1
    assert "secret customer DNS" not in str(attrs)


@pytest.mark.asyncio
async def test_orchestrator_records_run_agent_and_report_spans(mocker):
    reset_tracing()
    configure_in_memory_tracing(service_name="wiremind-python-test")

    client = mocker.MagicMock(spec=WiremindClient)
    client.get_flows = mocker.AsyncMock(return_value=[])
    client.get_dns = mocker.AsyncMock(return_value=[
        {"event": {"questions": [{"name": "verylongsuspiciousdomain.example"}], "rcode": "NOERROR"}}
    ])
    client.get_tls = mocker.AsyncMock(return_value=[])
    client.get_http = mocker.AsyncMock(return_value=[])

    orchestrator = Orchestrator(client)
    final_state = await orchestrator.run({
        "run_id": "run-1",
        "job_id": "job-1",
        "trace_id": "trace-1",
        "findings": [],
        "flows": [],
        "evidence": {},
        "next_steps": [],
        "summary": "",
        "current_task": "initial_analysis",
    })

    assert "summary" in final_state
    names = {span.name for span in finished_spans()}
    for name in {
        "orchestrator_run",
        "specialist_agent",
        "dns_agent",
        "tls_agent",
        "http_agent",
        "lateral_agent",
        "beacon_agent",
        "correlation",
        "report_generation",
    }:
        assert name in names

    root = span_named("orchestrator_run")[0]
    attrs = dict(root.attributes)
    assert attrs["run.id"] == "run-1"
    assert attrs["job.id"] == "job-1"


def test_report_generation_records_span():
    reset_tracing()
    configure_in_memory_tracing(service_name="wiremind-python-test")

    class EmptyChain:
        nodes = []
        edges = []
        mitre_mapping = []

    summary = SummaryGenerator().generate_summary(EmptyChain())

    assert "No suspicious activity" in summary
    spans = span_named("report_generation")
    assert len(spans) == 1
    attrs = dict(spans[0].attributes)
    assert attrs["chain.nodes"] == 0
    assert attrs["chain.edges"] == 0
