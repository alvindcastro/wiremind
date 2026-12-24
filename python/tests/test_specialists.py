import pytest
from unittest.mock import AsyncMock
from wiremind.agents.specialists import (
    DNSAgent, TLSAgent, HTTPAgent, LateralMovementAgent, BeaconingAgent
)
from wiremind.state import ForensicsState

@pytest.fixture
def mock_client():
    return AsyncMock()

@pytest.fixture
def empty_state():
    return ForensicsState(
        run_id="run-specialists",
        job_id="job-specialists",
        trace_id="trace-specialists",
        flows=[],
        findings=[],
        current_task="Test Task",
        evidence={},
        next_steps=[],
        summary=""
    )

@pytest.mark.asyncio
async def test_dns_agent(mock_client, empty_state):
    mock_client.get_dns.return_value = [
        {"event": {"questions": [{"name": "xjwqkzvbnmtr.com"}], "rcode": "NOERROR"}},
        {"event": {"questions": [{"name": "legit.com"}], "rcode": "NXDOMAIN"}}
    ]
    agent = DNSAgent(mock_client)
    result = await agent.run(empty_state)
    
    assert len(result["findings"]) == 2
    assert result["findings"][0]["type"] == "DNS_DGA_SUSPICION"
    assert result["findings"][1]["type"] == "DNS_NXDOMAIN"
    for finding in result["findings"]:
        assert finding["run_id"] == "run-specialists"
        assert finding["trace_id"] == "trace-specialists"
        assert finding["finding_id"].startswith("run-specialists:DNSAgent:")
        assert "raw_confidence" in finding
        assert "evidence_refs" in finding
        assert "mitre_refs" in finding
        assert "tool_trace" in finding
        assert finding["critique_status"] == "not_run"

@pytest.mark.asyncio
async def test_tls_agent(mock_client, empty_state):
    mock_client.get_tls.return_value = [
        {"event": {"sni": "google.com", "cipher_suites": ["TLS_RSA_WITH_RC4_128_SHA"]}}
    ]
    agent = TLSAgent(mock_client)
    result = await agent.run(empty_state)
    
    assert len(result["findings"]) == 1
    assert result["findings"][0]["type"] == "TLS_WEAK_CIPHER"

@pytest.mark.asyncio
async def test_http_agent(mock_client, empty_state):
    mock_client.get_http.return_value = [
        {"event": {"user_agent": "curl/7.68.0"}}
    ]
    agent = HTTPAgent(mock_client)
    result = await agent.run(empty_state)
    
    assert len(result["findings"]) == 1
    assert result["findings"][0]["type"] == "HTTP_CLI_AGENT"

@pytest.mark.asyncio
async def test_lateral_movement_agent(mock_client, empty_state):
    mock_client.get_flows.return_value = [
        {"flow": {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.5", "dst_port": 445}}
    ]
    agent = LateralMovementAgent(mock_client)
    result = await agent.run(empty_state)
    
    assert len(result["findings"]) == 1
    assert result["findings"][0]["type"] == "LATERAL_MOVEMENT_SMB"

@pytest.mark.asyncio
async def test_beaconing_agent(mock_client, empty_state):
    mock_client.get_flows.return_value = [
        {
            "flow": {"src_ip": "1.1.1.1", "dst_ip": "8.8.8.8"},
            "is_beacon": True,
            "beacon_interval_s": 60,
            "beacon_jitter": 0.05
        }
    ]
    agent = BeaconingAgent(mock_client)
    result = await agent.run(empty_state)
    
    assert len(result["findings"]) == 1
    assert result["findings"][0]["type"] == "C2_BEACONING"
    assert result["findings"][0]["confidence"] == 0.95
    assert result["findings"][0]["raw_confidence"] == 0.95


def flow_between(a, a_port, b, b_port, flow_id="flow", **enriched):
    """A flow as the API returns it: the parser sorts the two ends as text."""
    (src, src_port), (dst, dst_port) = sorted([(a, a_port), (b, b_port)], key=lambda end: f"{end[0]}:{end[1]}")
    return {"flow_id": flow_id, "flow": {"src_ip": src, "src_port": src_port, "dst_ip": dst, "dst_port": dst_port}, **enriched}


async def lateral_findings(mock_client, empty_state, *flows):
    mock_client.get_flows.return_value = list(flows)
    return (await LateralMovementAgent(mock_client).run(empty_state))["findings"]


@pytest.mark.asyncio
@pytest.mark.parametrize("client, server", [("10.0.0.5", "10.0.0.9"), ("10.0.0.9", "10.0.0.5"), ("fd00::1", "fd00::2")])
@pytest.mark.parametrize("port", [445, 135, 139])
async def test_smb_is_found_whichever_address_sorts_first(mock_client, empty_state, client, server, port):
    findings = await lateral_findings(mock_client, empty_state, flow_between(client, 50000, server, port))

    assert [(f["type"], f["src_ip"], f["dest_ip"]) for f in findings] == [("LATERAL_MOVEMENT_SMB", client, server)]
    # Every Windows workstation talks to its domain controller this way.
    assert findings[0]["severity"] == "LOW"


@pytest.mark.asyncio
async def test_repeated_smb_between_two_hosts_is_one_finding(mock_client, empty_state):
    findings = await lateral_findings(
        mock_client, empty_state,
        *(flow_between("10.0.0.9", 50000 + i, "10.0.0.5", 445, flow_id=f"smb-{i}") for i in range(3)),
        flow_between("10.0.0.9", 50010, "10.0.0.5", 135, flow_id="rpc"),
        flow_between("10.0.0.7", 50011, "10.0.0.5", 445, flow_id="other"),
    )

    assert [(f["flow_id"], f["src_ip"]) for f in findings] == [("smb-0", "10.0.0.9"), ("rpc", "10.0.0.9"), ("other", "10.0.0.7")]
    assert "3 connections" in findings[0]["description"]


@pytest.mark.asyncio
@pytest.mark.parametrize("a, a_port, b, b_port", [
    ("10.0.0.5", 50000, "8.8.8.8", 445),      # not internal
    ("172.200.0.1", 50000, "10.0.0.5", 445),  # 172.* but public
    ("10.0.0.5", 50000, "10.0.0.9", 443),     # not SMB or RPC
    ("", 50000, "10.0.0.9", 445),
])
async def test_other_flows_are_not_lateral_movement(mock_client, empty_state, a, a_port, b, b_port):
    assert await lateral_findings(mock_client, empty_state, flow_between(a, a_port, b, b_port)) == []


@pytest.mark.asyncio
async def test_known_bad_address_is_found_at_either_end(mock_client, empty_state):
    bad = {"is_malicious": True, "threat_score": 90}
    findings = await lateral_findings(
        mock_client, empty_state,
        flow_between("192.168.0.5", 50000, "103.0.0.1", 443, flow_id="sorts-first", src_threat=bad, dst_threat=None),
        flow_between("192.168.0.5", 50001, "203.0.113.9", 443, flow_id="sorts-second", src_threat={"is_malicious": False}, dst_threat=bad),
    )

    assert [(f["flow_id"], f["type"], f["src_ip"], f["dest_ip"], f["severity"]) for f in findings] == [
        ("sorts-first", "FLOW_MALICIOUS_DESTINATION", "192.168.0.5", "103.0.0.1", "HIGH"),
        ("sorts-second", "FLOW_MALICIOUS_DESTINATION", "192.168.0.5", "203.0.113.9", "HIGH"),
    ]
