from unittest.mock import AsyncMock

import pytest

from wiremind import main


@pytest.fixture
def api(mocker):
    client = mocker.patch("wiremind.main.WiremindClient").return_value
    client.save_findings = AsyncMock()
    client.close = AsyncMock()
    mocker.patch("wiremind.main.configure_logger")
    mocker.patch("wiremind.main.configure_tracing")
    orchestrator = mocker.patch("wiremind.main.Orchestrator").return_value
    orchestrator.run = AsyncMock(return_value={
        "run_id": "run-1", "findings": [{"type": "X"}], "summary": "s", "evidence": {"attack_chain": {"nodes": []}},
    })
    return client


@pytest.mark.asyncio
async def test_results_are_saved_when_one_job_is_analyzed(api):
    await main.run_analysis("http://api", "job-1")
    api.save_findings.assert_awaited_once_with("job-1", {
        "run_id": "run-1", "findings": [{"type": "X"}], "summary": "s", "attack_chain": {"nodes": []},
    })


@pytest.mark.asyncio
async def test_results_across_all_jobs_are_not_saved(api):
    await main.run_analysis("http://api")
    api.save_findings.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failed_save_is_reported(api, mocker):
    error = mocker.patch.object(main.logger, "error")
    api.save_findings.side_effect = RuntimeError("404")
    with pytest.raises(SystemExit) as exit_info:
        await main.run_analysis("http://api", "job-1")
    assert exit_info.value.code == 1
    assert error.call_args.args == ("findings_not_saved",)
