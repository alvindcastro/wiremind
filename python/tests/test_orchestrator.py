import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock
from wiremind.client import WiremindClient
from wiremind.agents.orchestrator import Orchestrator
from wiremind.tools.core import CoreTools, SearchQuery
from wiremind.tools.base import ToolRegistry

@pytest.fixture
def mock_client():
    client = MagicMock(spec=WiremindClient)
    client.get_flows = AsyncMock(return_value=[
        {"flow": {"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8", "protocol": "udp", "dst_port": 53}},
        {"flow": {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "tcp", "dst_port": 445}}
    ])
    client.get_dns = AsyncMock(return_value=[
        {"event": {"questions": [{"name": "malicious.domain.com"}], "rcode": "NXDOMAIN", "client_ip": "10.0.0.1"}}
    ])
    client.get_tls = AsyncMock(return_value=[
        {"event": {"sni": "suspicious.site", "cipher_suites": ["TLS_RSA_WITH_RC4_128_SHA"], "src_ip": "10.0.0.1"}}
    ])
    client.get_http = AsyncMock(return_value=[
        {"event": {"user_agent": "curl/7.68.0", "host": "example.com", "src_ip": "10.0.0.1"}}
    ])
    client.get_stats = AsyncMock(return_value={"total_flows": 2})
    return client

@pytest_asyncio.fixture
async def orchestrator(mock_client):
    return Orchestrator(mock_client)

@pytest.mark.asyncio
async def test_orchestrator_run(orchestrator):
    initial_state = {
        "findings": [],
        "evidence": {},
        "mitre_mapping": {},
        "pending_tasks": []
    }
    
    final_state = await orchestrator.run(initial_state)
    
    assert "findings" in final_state
    # Check if we have findings from different specialists
    types = [f["type"] for f in final_state["findings"]]
    assert "DNS_NXDOMAIN" in types
    assert "TLS_WEAK_CIPHER" in types
    assert "HTTP_CLI_AGENT" in types
    assert "LATERAL_MOVEMENT_SMB" in types

@pytest.mark.asyncio
async def test_core_tools(mock_client):
    tools = CoreTools(mock_client)
    
    # Test search_flows
    query = SearchQuery(ip="10.0.0.1")
    results = await tools.search_flows(query)
    assert len(results) == 2
    
    # Test get_stats
    stats = await tools.get_stats()
    assert stats["total_flows"] == 2
    
    # Test deep_dive_ip
    dive = await tools.deep_dive_ip(SearchQuery(ip="10.0.0.1"))
    assert len(dive["flows"]) == 2
    assert len(dive["dns"]) == 1
    assert len(dive["tls"]) == 1
    assert len(dive["http"]) == 1

def test_tool_registry():
    registry = ToolRegistry()
    mock_client_inst = MagicMock(spec=WiremindClient)
    tools = CoreTools(mock_client_inst)
    
    registry.register(tools.search_flows)
    registry.register(tools.get_stats)
    
    registered = registry.list_tools()
    assert len(registered) == 2
    assert any(t.name == "search_flows" for t in registered)
    assert any(t.name == "get_stats" for t in registered)


@pytest.mark.asyncio
async def test_each_finding_is_reported_once(orchestrator):
    final_state = await orchestrator.run()

    types = sorted(f["type"] for f in final_state["findings"])
    assert types == ["DNS_NXDOMAIN", "HTTP_CLI_AGENT", "LATERAL_MOVEMENT_SMB", "TLS_WEAK_CIPHER"]
    assert len(final_state["evidence"]["attack_chain"]["nodes"]) == len(types)
    assert f"identified **{len(types)}** suspicious events" in final_state["summary"]


@pytest.mark.asyncio
async def test_every_specialist_is_traced(orchestrator):
    final_state = await orchestrator.run()

    trace = final_state["agent_trace"]
    assert {event["agent"] for event in trace} == {
        "DNSAgent", "TLSAgent", "HTTPAgent", "LateralMovementAgent", "BeaconingAgent",
    }
    assert [event["sequence"] for event in trace] == list(range(1, len(trace) + 1))


@pytest.mark.asyncio
async def test_specialists_only_read_the_requested_job(orchestrator, mock_client):
    final_state = await orchestrator.run({"findings": [], "evidence": {}, "job_id": "job-1"})

    for method in (mock_client.get_flows, mock_client.get_dns, mock_client.get_tls, mock_client.get_http):
        assert method.await_args_list
        assert all(call.kwargs == {"job_id": "job-1"} for call in method.await_args_list)
    assert {f["job_id"] for f in final_state["findings"]} == {"job-1"}


@pytest.mark.asyncio
async def test_findings_say_where_and_when(mock_client):
    def event(flow_id, second, **fields):
        return {"event": {"flow_id": flow_id, "timestamp": f"2024-07-30T12:00:0{second}Z", **fields}}

    # The HTTP event happened first, so the timeline order differs from the agent order.
    mock_client.get_http.return_value = [event("h", 1, user_agent="curl/8.1")]
    mock_client.get_dns.return_value = [event("d", 3, rcode="NXDOMAIN", questions=[{"name": "a.example"}])]
    mock_client.get_tls.return_value = [event("t", 2, sni="b.example", cipher_suites=["TLS_RSA_WITH_RC4_128_SHA"])]
    mock_client.get_flows.return_value = [{
        "flow_id": "f", "is_beacon": True, "dst_threat": {"is_malicious": True},
        "flow": {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 445, "start_time": "2024-07-30T12:00:04Z"},
    }]

    final_state = await Orchestrator(mock_client).run()

    findings = final_state["findings"]
    assert {f["type"]: (f["flow_id"], f["timestamp"][-3:]) for f in findings} == {
        "DNS_NXDOMAIN": ("d", "03Z"), "TLS_WEAK_CIPHER": ("t", "02Z"), "HTTP_CLI_AGENT": ("h", "01Z"),
        "LATERAL_MOVEMENT_SMB": ("f", "04Z"), "FLOW_MALICIOUS_DESTINATION": ("f", "04Z"), "C2_BEACONING": ("f", "04Z"),
    }
    assert "Unknown Time" not in final_state["summary"]

    nodes = final_state["evidence"]["attack_chain"]["nodes"]
    assert [n["timestamp"] for n in nodes] == sorted(n["timestamp"] for n in nodes)
    for node in nodes:
        assert findings[node["finding_ref"]]["description"] == node["description"]
        assert node["source_ip"] == findings[node["finding_ref"]].get("src_ip")
