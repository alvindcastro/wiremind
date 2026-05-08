import os
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Optional

try:
    from opentelemetry import propagate, trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import SERVICE_NAME, Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.trace import NoOpTracerProvider, Status, StatusCode
except Exception:  # pragma: no cover - dependency fallback for local partial installs
    propagate = None
    trace = None
    OTLPSpanExporter = None
    SERVICE_NAME = "service.name"
    Resource = None
    TracerProvider = None
    BatchSpanProcessor = None
    SimpleSpanProcessor = None
    InMemorySpanExporter = None
    NoOpTracerProvider = None
    Status = None
    StatusCode = None

_memory_exporter = None


def configure_tracing(
    *,
    enabled: Optional[bool] = None,
    service_name: Optional[str] = None,
    otlp_endpoint: Optional[str] = None,
    sample_ratio: Optional[float] = None,
) -> None:
    if trace is None:
        return

    enabled = _env_bool("OTEL_ENABLED", False) if enabled is None else enabled
    service_name = service_name or os.getenv("OTEL_SERVICE_NAME", "wiremind-python")
    otlp_endpoint = otlp_endpoint or os.getenv(
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "http://localhost:4318/v1/traces",
    )

    if not enabled:
        trace.set_tracer_provider(NoOpTracerProvider())
        return

    provider = _provider(service_name)
    exporter = OTLPSpanExporter(endpoint=otlp_endpoint)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)


def configure_in_memory_tracing(*, service_name: str = "wiremind-python-test"):
    if trace is None or InMemorySpanExporter is None:
        raise RuntimeError("OpenTelemetry SDK is not installed")
    global _memory_exporter
    _memory_exporter = InMemorySpanExporter()
    provider = _provider(service_name)
    provider.add_span_processor(SimpleSpanProcessor(_memory_exporter))
    trace.set_tracer_provider(provider)
    return _memory_exporter


def reset_tracing() -> None:
    global _memory_exporter
    _memory_exporter = None
    if trace is not None:
        trace._TRACER_PROVIDER = None
        trace._TRACER_PROVIDER_SET_ONCE._done = False


def finished_spans():
    if _memory_exporter is None:
        return []
    return list(_memory_exporter.get_finished_spans())


def trace_headers(headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers = dict(headers or {})
    if propagate is not None:
        propagate.inject(headers)
    return headers


@contextmanager
def start_span(name: str, attributes: Optional[Dict[str, Any]] = None):
    if trace is None:
        yield _NoopSpan()
        return

    with trace.get_tracer("wiremind").start_as_current_span(name) as span:
        for key, value in (attributes or {}).items():
            if value is not None:
                span.set_attribute(key, value)
        try:
            yield span
        except Exception as exc:
            record_exception(span, exc)
            raise


def set_attributes(span: Any, attributes: Dict[str, Any]) -> None:
    for key, value in attributes.items():
        if value is not None and hasattr(span, "set_attribute"):
            span.set_attribute(key, value)


def record_exception(span: Any, exc: Exception) -> None:
    if not hasattr(span, "record_exception"):
        return
    span.record_exception(exc)
    if Status is not None and StatusCode is not None:
        span.set_status(Status(StatusCode.ERROR, exc.__class__.__name__))


def count_result(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, dict):
        return len(value)
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        try:
            return len(value)
        except TypeError:
            return 0
    return 1


def _provider(service_name: str):
    resource = Resource.create({SERVICE_NAME: service_name})
    return TracerProvider(resource=resource)


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


class _NoopSpan:
    def set_attribute(self, *args, **kwargs):
        return None

    def record_exception(self, *args, **kwargs):
        return None

    def set_status(self, *args, **kwargs):
        return None
