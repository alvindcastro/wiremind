import json

import pytest
import httpx
from wiremind.client import WiremindClient
from wiremind.tracing import configure_in_memory_tracing, reset_tracing

@pytest.fixture
async def client():
    wm_client = WiremindClient(base_url="http://mock-api")
    yield wm_client
    await wm_client.close()

@pytest.mark.asyncio
async def test_get_flows(client, respx_mock):
    respx_mock.get("http://mock-api/api/v1/flows").mock(return_value=httpx.Response(200, json=[{"id": "flow1"}]))
    flows = await client.get_flows()
    assert len(flows) == 1
    assert flows[0]["id"] == "flow1"

@pytest.mark.asyncio
async def test_get_stats(client, respx_mock):
    respx_mock.get("http://mock-api/api/v1/stats").mock(return_value=httpx.Response(200, json={"total_flows": 10}))
    stats = await client.get_stats()
    assert stats["total_flows"] == 10

@pytest.mark.asyncio
async def test_client_injects_traceparent_header(client, respx_mock):
    reset_tracing()
    configure_in_memory_tracing(service_name="wiremind-python-test")

    def handler(request):
        assert "traceparent" in request.headers
        return httpx.Response(200, json=[])

    respx_mock.get("http://mock-api/api/v1/flows").mock(side_effect=handler)
    await client.get_flows()

@pytest.mark.asyncio
async def test_api_error(client, respx_mock):
    respx_mock.get("http://mock-api/api/v1/flows").mock(return_value=httpx.Response(500))
    with pytest.raises(httpx.HTTPStatusError):
        await client.get_flows()


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["flows", "dns", "tls", "http", "icmp"])
async def test_evidence_can_be_scoped_to_a_job(client, respx_mock, endpoint):
    route = respx_mock.get(f"http://mock-api/api/v1/{endpoint}").mock(return_value=httpx.Response(200, json=[]))
    await getattr(client, f"get_{endpoint}")(job_id="job-1", limit=7)
    assert dict(route.calls.last.request.url.params) == {"job_id": "job-1", "limit": "7"}

@pytest.mark.asyncio
async def test_truncated_evidence_is_logged(client, respx_mock, mocker):
    warning = mocker.patch("wiremind.client.logger.warning")
    respx_mock.get("http://mock-api/api/v1/dns").mock(return_value=httpx.Response(200, json=[{}, {}]))
    await client.get_dns(limit=3)
    warning.assert_not_called()
    await client.get_dns(limit=2)
    warning.assert_called_once()

@pytest.mark.asyncio
async def test_stats_can_be_scoped_to_a_job(client, respx_mock):
    route = respx_mock.get("http://mock-api/api/v1/stats").mock(return_value=httpx.Response(200, json={"flows": 1}))
    await client.get_stats(job_id="job-1")
    assert dict(route.calls.last.request.url.params) == {"job_id": "job-1"}

@pytest.mark.asyncio
async def test_findings_are_saved_to_their_job(client, respx_mock):
    route = respx_mock.post("http://mock-api/api/v1/jobs/job-1/findings").mock(return_value=httpx.Response(201, json={}))
    await client.save_findings("job-1", {"run_id": "run-1", "findings": []})
    assert json.loads(route.calls.last.request.content) == {"run_id": "run-1", "findings": []}

    respx_mock.post("http://mock-api/api/v1/jobs/gone/findings").mock(return_value=httpx.Response(404))
    with pytest.raises(httpx.HTTPStatusError):
        await client.save_findings("gone", {"run_id": "run-1", "findings": []})


@pytest.mark.asyncio
@pytest.mark.parametrize("key, want", [("wm_secret", "Bearer wm_secret"), (" wm_secret\r\n", "Bearer wm_secret"), ("", None), (None, None)])
async def test_client_sends_the_api_key_from_the_environment(monkeypatch, respx_mock, key, want):
    monkeypatch.delenv("WIREMIND_API_KEY", raising=False)
    if key is not None:
        monkeypatch.setenv("WIREMIND_API_KEY", key)
    get = respx_mock.get("http://mock-api/api/v1/flows").mock(return_value=httpx.Response(200, json=[]))
    post = respx_mock.post("http://mock-api/api/v1/jobs/j/findings").mock(return_value=httpx.Response(200, json={}))

    wm_client = WiremindClient(base_url="http://mock-api")
    await wm_client.get_flows()
    await wm_client.save_findings("j", {})
    await wm_client.close()

    for route in (get, post):
        assert route.calls.last.request.headers.get("authorization") == want


def test_api_keys_are_redacted_from_logs():
    from wiremind.logger import redact_string

    key = "wm_1a2b3c4d_" + "0f" * 32
    assert "0f0f" not in redact_string(f"request failed with {key}")
