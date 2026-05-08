from wiremind.logger import (
    bind_correlation_context,
    clear_correlation_context,
    redact_sensitive_fields,
)


def test_redact_sensitive_fields_keeps_correlation_and_hides_paths_and_secrets():
    event = redact_sensitive_fields(
        None,
        "info",
        {
            "event": "analysis_failed",
            "request_id": "req-1",
            "trace_id": "trace-1",
            "job_id": "job-1",
            "worker_id": "worker-1",
            "run_id": "run-1",
            "stage": "agent",
            "input_path": "/root/data/customer-secret/capture.pcap",
            "api_key": "sk-ant-secret",
            "error": "open /root/data/customer-secret/capture.pcap: token=top-secret",
        },
    )

    assert event["request_id"] == "req-1"
    assert event["trace_id"] == "trace-1"
    assert event["job_id"] == "job-1"
    assert event["worker_id"] == "worker-1"
    assert event["run_id"] == "run-1"
    assert event["stage"] == "agent"
    assert event["input_path"] == "capture.pcap"
    assert event["api_key"] == "[redacted]"
    rendered = str(event)
    assert "/root/data/customer-secret" not in rendered
    assert "sk-ant-secret" not in rendered
    assert "top-secret" not in rendered


def test_bind_correlation_context_rejects_sensitive_context_values():
    bound = bind_correlation_context(
        request_id="req-1",
        trace_id="trace-1",
        job_id="job-1",
        run_id="run-1",
        input_path="/root/data/private/capture.pcap",
        api_key="sk-ant-secret",
    )
    try:
        assert bound["request_id"] == "req-1"
        assert bound["trace_id"] == "trace-1"
        assert bound["job_id"] == "job-1"
        assert bound["run_id"] == "run-1"
        assert "input_path" not in bound
        assert "api_key" not in bound
    finally:
        clear_correlation_context()
