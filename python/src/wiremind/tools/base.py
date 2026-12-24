from typing import Any, Callable, Dict, List, Optional, Type
from pydantic import BaseModel, Field
import functools
import inspect
from wiremind import tracing
from wiremind.ai_observability import (
    attach_sentry_ai_context,
    observe_tool_call,
    timed,
    tool_nested_shape_warnings,
)

class WiremindTool:
    """
    Standardized decorator for Wiremind AI tools.
    Inspired by LangChain's tool decorator but simplified for our forensics needs.
    """
    def __init__(
        self,
        name: str,
        description: str,
        args_schema: Optional[Type[BaseModel]] = None,
    ):
        self.name = name
        self.description = description
        self.args_schema = args_schema

    def __call__(self, func: Callable) -> Callable:
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            trace_recorder = kwargs.pop("trace_recorder", None)
            started_at = timed()
            if trace_recorder is not None:
                attach_sentry_ai_context(
                    run_id=trace_recorder.run_id,
                    job_id=trace_recorder.job_id,
                    trace_id=trace_recorder.trace_id,
                    agent=trace_recorder.agent,
                    tool_name=self.name,
                )
            with tracing.start_span("tool_call", {"tool.name": self.name}) as span:
                try:
                    self._validate_args(args, kwargs)
                except ValueError:
                    observe_tool_call(
                        recorder=trace_recorder,
                        tool_name=self.name,
                        allowed=True,
                        argument_validation="failed",
                        started_at=started_at,
                        api_error_class="validation_error",
                    )
                    span.set_attribute("argument.validation", "failed")
                    raise

                try:
                    result = await func(*args, **kwargs)
                except Exception as exc:
                    observe_tool_call(
                        recorder=trace_recorder,
                        tool_name=self.name,
                        allowed=True,
                        started_at=started_at,
                        api_error_class=exc.__class__.__name__,
                    )
                    raise

                warnings = tool_nested_shape_warnings(self.name, result)
                span.set_attribute("result.count", tracing.count_result(result))
                if warnings:
                    span.set_attribute("nested_shape.warning_count", len(warnings))
                observe_tool_call(
                    recorder=trace_recorder,
                    tool_name=self.name,
                    allowed=True,
                    started_at=started_at,
                    result=result,
                    nested_shape_warnings=warnings,
                )
                return result
        
        wrapper._is_wiremind_tool = True
        wrapper.name = self.name
        wrapper.description = self.description
        wrapper.args_schema = self.args_schema
        return wrapper

    def _validate_args(self, args: tuple, kwargs: Dict[str, Any]) -> None:
        if self.args_schema is None:
            return

        candidate = None
        if len(args) > 1:
            candidate = args[1]
        elif kwargs:
            signature = inspect.signature(self.args_schema)
            for key in kwargs:
                if key in signature.parameters or key == "query":
                    candidate = kwargs[key]
                    break

        if not isinstance(candidate, self.args_schema):
            raise ValueError(f"{self.name} arguments must be {self.args_schema.__name__}")

def is_tool(obj: Any) -> bool:
    """Checks if an object is a decorated WiremindTool."""
    return getattr(obj, "_is_wiremind_tool", False)

class ToolRegistry:
    """Registry to keep track of available tools for agents."""
    def __init__(self):
        self._tools: Dict[str, Callable] = {}

    def register(self, tool: Callable):
        if not is_tool(tool):
            raise ValueError(f"Object {tool} is not a WiremindTool")
        self._tools[tool.name] = tool

    def get_tool(self, name: str) -> Optional[Callable]:
        return self._tools.get(name)

    def list_tools(self) -> List[Callable]:
        return list(self._tools.values())

    async def call_tool(self, name: str, *args, trace_recorder=None, **kwargs):
        tool = self.get_tool(name)
        if tool is None:
            observe_tool_call(
                recorder=trace_recorder,
                tool_name=name,
                allowed=False,
                api_error_class="tool_not_allowed",
            )
            raise KeyError(f"Unknown tool: {name}")
        return await tool(*args, trace_recorder=trace_recorder, **kwargs)
