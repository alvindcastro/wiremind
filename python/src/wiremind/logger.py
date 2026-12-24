import os
import re
import sys
from pathlib import PurePath

import structlog
import sentry_sdk

CORRELATION_FIELDS = {
    "request_id",
    "trace_id",
    "job_id",
    "worker_id",
    "run_id",
    "finding_id",
    "agent",
    "provider",
    "model",
    "purpose",
    "pricing_version",
    "budget_state",
    "estimated_cost",
    "actual_cost",
    "budget_remaining",
    "tool_name",
    "stage",
    "status",
    "latency_ms",
    "error_class",
}
PATH_FIELDS = {"input_path", "output_path", "path", "file"}
SECRET_FIELDS = {"api_key", "token", "password", "secret", "dsn", "payload", "evidence"}

_UNIX_FILE_PATH = re.compile(r"(?:/[A-Za-z0-9._~@%+\-=]+)+\.[A-Za-z0-9]+")
_WINDOWS_FILE_PATH = re.compile(r"[A-Za-z]:\\(?:[^\\\s:]+\\)*[^\\\s:]+\.[A-Za-z0-9]+")
_SECRET_ASSIGNMENT = re.compile(r"(?i)(api[_-]?key|token|password|secret|dsn)=([^\s,;]+)")
_SECRET_TOKEN = re.compile(r"(?i)sk-(?:ant-)?[A-Za-z0-9_-]+|wm_[0-9a-f]{8}_[0-9a-f]+")


def redact_path(path: str) -> str:
    if not path:
        return path
    normalized = path.replace("\\", "/").strip()
    name = PurePath(normalized).name
    return name or "[redacted_path]"


def redact_string(value: str) -> str:
    value = _SECRET_TOKEN.sub("[redacted]", value)
    value = _SECRET_ASSIGNMENT.sub(r"\1=[redacted]", value)
    value = _UNIX_FILE_PATH.sub(lambda match: redact_path(match.group(0)), value)
    value = _WINDOWS_FILE_PATH.sub(lambda match: redact_path(match.group(0)), value)
    return value


def redact_sensitive_fields(logger, method_name, event_dict):
    redacted = {}
    for key, value in event_dict.items():
        normalized_key = key.lower()
        if normalized_key in SECRET_FIELDS:
            redacted[key] = "[redacted]"
        elif normalized_key in PATH_FIELDS and isinstance(value, str):
            redacted[key] = redact_path(value)
        elif isinstance(value, str):
            redacted[key] = redact_string(value)
        else:
            redacted[key] = value
    return redacted


def bind_correlation_context(**fields):
    safe_fields = {
        key: value
        for key, value in fields.items()
        if key in CORRELATION_FIELDS and value is not None
    }
    structlog.contextvars.bind_contextvars(**safe_fields)
    return safe_fields


def clear_correlation_context():
    structlog.contextvars.clear_contextvars()


def configure_logger():
    # Initialize Sentry if DSN is provided
    sentry_dsn = os.getenv("SENTRY_DSN")
    if sentry_dsn:
        sentry_sdk.init(
            dsn=sentry_dsn,
            environment=os.getenv("SENTRY_ENVIRONMENT", "production"),
            release=os.getenv("SENTRY_RELEASE"),
        )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            redact_sensitive_fields,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer()
            if not sys.stdout.isatty()
            else structlog.dev.ConsoleRenderer(),
        ],
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name):
    return structlog.get_logger(name)
