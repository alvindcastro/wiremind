from __future__ import annotations

import itertools
import re
import time
import uuid
from collections import Counter, defaultdict
from enum import Enum
from pathlib import PurePath
from typing import Any, Dict, Iterable, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class FindingSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceRef(BaseModel):
    kind: str
    ref: str
    summary: Optional[str] = None


class MITRERef(BaseModel):
    technique_id: str
    tactic: Optional[str] = None
    name: Optional[str] = None


class ToolTraceSummary(BaseModel):
    tool_calls: int = 0
    denied_calls: int = 0
    validation_failures: int = 0
    api_errors: int = 0
    warnings: List[str] = Field(default_factory=list)


class FindingEnvelope(BaseModel):
    model_config = ConfigDict(extra="allow")

    trace_id: Optional[str] = None
    run_id: str
    job_id: Optional[str] = None
    finding_id: str
    agent: str
    type: str
    severity: str
    raw_confidence: float
    calibrated_confidence: Optional[float] = None
    confidence: float
    description: str
    details: Optional[str] = None
    evidence_refs: List[EvidenceRef] = Field(default_factory=list)
    mitre_refs: List[MITRERef] = Field(default_factory=list)
    tool_trace: ToolTraceSummary = Field(default_factory=ToolTraceSummary)
    critique_status: str = "not_run"
    timestamp: Optional[str] = None


class AgentVerdict(BaseModel):
    run_id: str
    job_id: Optional[str] = None
    trace_id: Optional[str] = None
    agent: str
    findings: List[FindingEnvelope] = Field(default_factory=list)
    trace_events: List[Dict[str, Any]] = Field(default_factory=list)
    cost_summary: Dict[str, Any] = Field(default_factory=dict)


class EvalMetrics(BaseModel):
    precision_by_type: Dict[str, float] = Field(default_factory=dict)
    recall_by_type: Dict[str, float] = Field(default_factory=dict)
    severity_correctness: float = 0.0
    evidence_completeness: float = 0.0
    mitre_mapping_correctness: float = 0.0
    duplicate_finding_rate: float = 0.0
    false_positive_suppression_impact: float = 0.0


class RAGMetrics(BaseModel):
    recall_at_k: float = 0.0
    mrr: float = 0.0
    empty_store_behavior: float = 0.0
    stale_irrelevant_context_rate: float = 0.0


class CalibrationMetrics(BaseModel):
    brier_score: float = 0.0
    expected_calibration_error: float = 0.0


class CostCallRecord(BaseModel):
    call_id: str
    run_id: str
    job_id: Optional[str] = None
    agent: str
    provider: str
    model: str
    model_tier: str
    purpose: str
    prompt_tokens: int
    completion_tokens: int
    cached_tokens: int = 0
    estimated_cost: float
    actual_cost: Optional[float] = None
    pricing_version: Optional[str] = None
    budget_remaining: float
    budget_state: str
    skipped_call_reason: Optional[str] = None
    fallback_reason: Optional[str] = None
    retry_count: int = 0
    terminal_provider: Optional[str] = None
    quality_delta: Optional[float] = None
    cost_delta: Optional[float] = None


_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~@%+\-=]+)+")
_SECRET_RE = re.compile(r"(?i)(api[_-]?key|token|password|secret|dsn)=([^\s,;]+)")
_SECRET_WORD_RE = re.compile(r"(?i)\b(api[_-]?key|token|password|secret|dsn)\b")


def normalize_finding(
    finding: Dict[str, Any],
    *,
    run_id: Optional[str],
    job_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    evidence_refs: Optional[List[EvidenceRef | Dict[str, Any]]] = None,
    mitre_refs: Optional[List[MITRERef | Dict[str, Any]]] = None,
    tool_trace: Optional[ToolTraceSummary | Dict[str, Any]] = None,
    critique_status: str = "not_run",
    finding_index: int = 0,
) -> Dict[str, Any]:
    agent = str(finding.get("agent") or "UnknownAgent")
    finding_type = str(finding.get("type") or "UNKNOWN_FINDING")
    run_id = str(run_id or finding.get("run_id") or "run-unset")
    job_id = job_id or finding.get("job_id")
    trace_id = trace_id or finding.get("trace_id")
    raw_confidence = _bounded_float(
        finding.get("raw_confidence", finding.get("confidence", 0.0))
    )
    calibrated_confidence = finding.get("calibrated_confidence")
    calibrated = None if calibrated_confidence is None else _bounded_float(calibrated_confidence)
    confidence = calibrated if calibrated is not None else raw_confidence
    severity = _normalize_severity(finding.get("severity", FindingSeverity.LOW.value))

    evidence = _coerce_evidence_refs(evidence_refs or finding.get("evidence_refs") or [])
    if not evidence:
        evidence = _default_evidence_refs(finding)

    mitre = _coerce_mitre_refs(mitre_refs or finding.get("mitre_refs") or [])
    if not mitre:
        mitre = _default_mitre_refs(finding)

    tool_summary = _coerce_tool_trace(tool_trace or finding.get("tool_trace"))
    finding_id = str(
        finding.get("finding_id")
        or f"{run_id}:{agent}:{finding_type}:{finding_index}"
    )

    envelope = FindingEnvelope(
        trace_id=trace_id,
        run_id=run_id,
        job_id=job_id,
        finding_id=finding_id,
        agent=agent,
        type=finding_type,
        severity=severity,
        raw_confidence=raw_confidence,
        calibrated_confidence=calibrated,
        confidence=confidence,
        description=str(finding.get("description") or finding.get("details") or finding_type),
        details=finding.get("details"),
        evidence_refs=evidence,
        mitre_refs=mitre,
        tool_trace=tool_summary,
        critique_status=str(finding.get("critique_status") or critique_status),
        timestamp=finding.get("timestamp"),
    )
    data = envelope.model_dump()

    reserved = set(data)
    for key, value in finding.items():
        if key == "confidence":
            data[key] = confidence
        elif key not in reserved and key not in {"mitre_refs", "evidence_refs", "tool_trace"}:
            data[key] = value
    data.setdefault("confidence", confidence)
    return data


def normalize_findings(
    findings: List[Dict[str, Any]],
    *,
    state: Optional[Dict[str, Any]],
    agent: str,
    recorder: Optional["AgentTraceRecorder"] = None,
) -> List[Dict[str, Any]]:
    state = state or {}
    normalized = []
    for index, finding in enumerate(findings):
        finding.setdefault("agent", agent)
        normalized_finding = normalize_finding(
            finding,
            run_id=state.get("run_id"),
            job_id=state.get("job_id"),
            trace_id=state.get("trace_id"),
            tool_trace=recorder.tool_trace_summary() if recorder else None,
            finding_index=index,
        )
        normalized.append(normalized_finding)
        if recorder:
            recorder.finding_emitted(normalized_finding["finding_id"])
    return normalized


def recorder_from_state(state: Optional[Dict[str, Any]], agent: str) -> "AgentTraceRecorder":
    state = state or {}
    sink = state.setdefault("agent_trace", []) if isinstance(state, dict) else []
    return AgentTraceRecorder(
        run_id=state.get("run_id"),
        job_id=state.get("job_id"),
        trace_id=state.get("trace_id"),
        agent=agent,
        sink=sink,
    )


class AgentTraceRecorder:
    def __init__(
        self,
        *,
        run_id: Optional[str] = None,
        job_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        agent: Optional[str] = None,
        sink: Optional[List[Dict[str, Any]]] = None,
    ):
        self.run_id = run_id
        self.job_id = job_id
        self.trace_id = trace_id
        self.agent = agent
        self.events = sink if sink is not None else []
        self._sequence = itertools.count(len(self.events) + 1)

    def reason(self, message: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.record("reason", message=message, payload=payload or {})

    def tool_call(
        self,
        tool_name: str,
        *,
        allowed: bool,
        argument_validation: str = "passed",
        latency_ms: float = 0.0,
        result_size: int = 0,
        api_error_class: Optional[str] = None,
        nested_shape_warnings: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return self.record(
            "tool_call",
            tool_name=tool_name,
            allowed=allowed,
            argument_validation=argument_validation,
            latency_ms=round(latency_ms, 3),
            result_size=result_size,
            api_error_class=api_error_class,
            nested_shape_warnings=nested_shape_warnings or [],
        )

    def observation(self, message: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.record("observation", message=message, payload=payload or {})

    def decision(self, message: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.record("decision", message=message, payload=payload or {})

    def finding_emitted(self, finding_id: str) -> Dict[str, Any]:
        return self.record("finding_emitted", finding_id=finding_id)

    def error(self, error_class: str, message: str) -> Dict[str, Any]:
        return self.record("error", error_class=error_class, message=message)

    def budget_exhausted(
        self,
        provider: str,
        model: str,
        purpose: str,
        *,
        estimated_cost: float,
        remaining_budget: float,
    ) -> Dict[str, Any]:
        return self.record(
            "budget_exhausted",
            provider=provider,
            model=model,
            purpose=purpose,
            estimated_cost=estimated_cost,
            remaining_budget=remaining_budget,
        )

    def record(self, event: str, **fields: Any) -> Dict[str, Any]:
        entry = {
            "sequence": next(self._sequence),
            "event": event,
            "run_id": self.run_id,
            "job_id": self.job_id,
            "trace_id": self.trace_id,
            "agent": self.agent,
        }
        entry.update(_redact(fields))
        self.events.append(entry)
        return entry

    def tool_trace_summary(self) -> ToolTraceSummary:
        calls = [event for event in self.events if event.get("event") == "tool_call"]
        warnings = []
        for event in calls:
            warnings.extend(event.get("nested_shape_warnings") or [])
        return ToolTraceSummary(
            tool_calls=sum(1 for event in calls if event.get("allowed")),
            denied_calls=sum(1 for event in calls if event.get("allowed") is False),
            validation_failures=sum(
                1 for event in calls if event.get("argument_validation") == "failed"
            ),
            api_errors=sum(1 for event in calls if event.get("api_error_class")),
            warnings=warnings,
        )


class FindingQualityEvaluator:
    def evaluate(
        self,
        predicted: List[Dict[str, Any]],
        expected: List[Dict[str, Any]],
    ) -> EvalMetrics:
        predicted = predicted or []
        expected = expected or []
        expected_by_type = defaultdict(list)
        for finding in expected:
            expected_by_type[finding.get("type")].append(finding)

        unique_predicted_by_type = defaultdict(set)
        for finding in predicted:
            if finding.get("suppressed"):
                continue
            unique_predicted_by_type[finding.get("type")].add(_finding_signature(finding))

        precision_by_type = {}
        for finding_type, signatures in unique_predicted_by_type.items():
            if not signatures:
                precision_by_type[finding_type] = 0.0
                continue
            true_positive = 1.0 if expected_by_type.get(finding_type) else 0.0
            precision_by_type[finding_type] = true_positive / len(signatures)

        recall_by_type = {}
        predicted_types = set(unique_predicted_by_type)
        for finding_type, items in expected_by_type.items():
            recall_by_type[finding_type] = 1.0 if finding_type in predicted_types and items else 0.0

        total_predicted = len(predicted)
        if total_predicted == 0:
            return EvalMetrics(precision_by_type=precision_by_type, recall_by_type=recall_by_type)

        severity_matches = 0
        for finding in predicted:
            expected_match = _first_expected_for_type(expected_by_type, finding.get("type"))
            if (
                expected_match
                and not _is_duplicate(predicted, finding)
                and _normalize_severity(finding.get("severity")) == _normalize_severity(expected_match.get("severity"))
            ):
                severity_matches += 1

        duplicate_count = total_predicted - len({_finding_signature(finding) for finding in predicted})
        return EvalMetrics(
            precision_by_type=precision_by_type,
            recall_by_type=recall_by_type,
            severity_correctness=severity_matches / total_predicted,
            evidence_completeness=sum(1 for finding in predicted if finding.get("evidence_refs")) / total_predicted,
            mitre_mapping_correctness=sum(1 for finding in predicted if finding.get("mitre_refs")) / total_predicted,
            duplicate_finding_rate=duplicate_count / total_predicted,
            false_positive_suppression_impact=sum(1 for finding in predicted if finding.get("suppressed")) / total_predicted,
        )


class RAGEvaluator:
    def evaluate(self, queries: List[Dict[str, Any]], *, k: int) -> RAGMetrics:
        queries = queries or []
        if not queries:
            return RAGMetrics()

        hits = 0
        reciprocal_rank_sum = 0.0
        empty_queries = 0
        stale_or_irrelevant = 0
        result_count = 0

        for query in queries:
            expected_ids = set(query.get("expected_doc_ids") or [])
            results = list(query.get("results") or [])[:k]
            if not results:
                empty_queries += 1
            first_hit_rank = None
            for rank, result in enumerate(results, start=1):
                result_id = result.get("id") or result.get("doc_id")
                result_count += 1
                is_relevant = result_id in expected_ids
                if result.get("is_stale") or not is_relevant:
                    stale_or_irrelevant += 1
                if is_relevant and first_hit_rank is None:
                    first_hit_rank = rank
            if first_hit_rank is not None:
                hits += 1
                reciprocal_rank_sum += 1.0 / first_hit_rank

        denominator = result_count + empty_queries
        return RAGMetrics(
            recall_at_k=hits / len(queries),
            mrr=reciprocal_rank_sum / len(queries),
            empty_store_behavior=empty_queries / len(queries),
            stale_irrelevant_context_rate=(
                stale_or_irrelevant / denominator if denominator else 0.0
            ),
        )


class ConfidenceCalibrationEvaluator:
    def evaluate(
        self,
        findings: List[Dict[str, Any]],
        *,
        truth: Dict[str, bool],
        buckets: int = 10,
    ) -> CalibrationMetrics:
        scored = []
        for finding in findings:
            finding_id = finding.get("finding_id")
            if finding_id not in truth:
                continue
            confidence = finding.get("calibrated_confidence")
            if confidence is None:
                confidence = finding.get("raw_confidence", finding.get("confidence", 0.0))
            scored.append((_bounded_float(confidence), 1.0 if truth[finding_id] else 0.0))

        if not scored:
            return CalibrationMetrics()

        brier_score = sum((confidence - outcome) ** 2 for confidence, outcome in scored) / len(scored)
        bucket_count = max(1, buckets)
        bucketed = defaultdict(list)
        for confidence, outcome in scored:
            index = min(bucket_count - 1, int(confidence * bucket_count))
            bucketed[index].append((confidence, outcome))

        ece = 0.0
        for values in bucketed.values():
            avg_confidence = sum(confidence for confidence, _ in values) / len(values)
            accuracy = sum(outcome for _, outcome in values) / len(values)
            ece += (len(values) / len(scored)) * abs(avg_confidence - accuracy)

        return CalibrationMetrics(
            brier_score=brier_score,
            expected_calibration_error=ece,
        )


class CostMetricsRecorder:
    def __init__(self):
        self._values = Counter()
        self._labels: Dict[str, Dict[str, str]] = {}

    def record_planned(self, record: CostCallRecord) -> None:
        self._values["planned_calls"] += 1
        self._values["prompt_tokens"] += record.prompt_tokens
        self._values["completion_tokens"] += record.completion_tokens
        self._values["cached_tokens"] += record.cached_tokens
        self._values["estimated_spend"] += record.estimated_cost
        self._remember_labels(record)

    def record_executed(self, record: CostCallRecord) -> None:
        self._values["executed_calls"] += 1
        self._values["actual_spend"] += record.actual_cost or 0.0
        self._remember_labels(record)

    def record_skipped(self, record: CostCallRecord) -> None:
        self._values["skipped_calls"] += 1
        if record.fallback_reason:
            self._values["fallback_spend_delta"] += (
                record.cost_delta
                if record.cost_delta is not None
                else record.estimated_cost - (record.actual_cost or 0.0)
            )
        self._remember_labels(record)

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        metric_names = {
            "planned_calls",
            "executed_calls",
            "skipped_calls",
            "prompt_tokens",
            "completion_tokens",
            "cached_tokens",
            "estimated_spend",
            "actual_spend",
            "fallback_spend_delta",
        }
        return {
            name: {
                "value": self._values.get(name, 0),
                "labels": self._labels.get(name, {}),
            }
            for name in metric_names
        }

    def _remember_labels(self, record: CostCallRecord) -> None:
        labels = {
            "provider": record.provider,
            "model_tier": record.model_tier,
            "agent_class": _agent_class(record.agent),
            "purpose": record.purpose,
        }
        for name in {
            "planned_calls",
            "executed_calls",
            "skipped_calls",
            "prompt_tokens",
            "completion_tokens",
            "cached_tokens",
            "estimated_spend",
            "actual_spend",
            "fallback_spend_delta",
        }:
            self._labels.setdefault(name, labels)


class BudgetLedger:
    def __init__(
        self,
        *,
        run_id: str,
        total_budget: float,
        job_id: Optional[str] = None,
        metrics: Optional[CostMetricsRecorder] = None,
    ):
        self.run_id = run_id
        self.job_id = job_id
        self.total_budget = total_budget
        self.remaining_budget = total_budget
        self.metrics = metrics or CostMetricsRecorder()
        self.records: Dict[str, CostCallRecord] = {}
        self.budget_events: List[Dict[str, Any]] = []
        self._availability_recorded = False

    def plan_call(
        self,
        *,
        agent: str,
        provider: str,
        model: str,
        model_tier: str,
        purpose: str,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int,
        estimated_cost: float,
        pricing_version: Optional[str],
        fallback_reason: Optional[str] = None,
        retry_count: int = 0,
        terminal_provider: Optional[str] = None,
        quality_delta: Optional[float] = None,
        cost_delta: Optional[float] = None,
    ) -> CostCallRecord:
        if not self._availability_recorded:
            self._event("budget_available", budget_remaining=self.remaining_budget)
            self._availability_recorded = True

        state = "reserved"
        skipped_reason = None
        if not pricing_version:
            state = "unknown_pricing"
            skipped_reason = "unknown_pricing"
        elif estimated_cost > self.remaining_budget:
            state = "budget_exhausted"
            skipped_reason = "budget_exhausted"

        record = CostCallRecord(
            call_id=str(uuid.uuid4()),
            run_id=self.run_id,
            job_id=self.job_id,
            agent=agent,
            provider=provider,
            model=model,
            model_tier=model_tier,
            purpose=purpose,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=cached_tokens,
            estimated_cost=estimated_cost,
            pricing_version=pricing_version,
            budget_remaining=self.remaining_budget,
            budget_state=state,
            skipped_call_reason=skipped_reason,
            fallback_reason=fallback_reason,
            retry_count=retry_count,
            terminal_provider=terminal_provider,
            quality_delta=quality_delta,
            cost_delta=cost_delta,
        )
        self.records[record.call_id] = record
        self.metrics.record_planned(record)

        if state == "reserved":
            self.remaining_budget -= estimated_cost
            record.budget_remaining = self.remaining_budget
            self._event("reserved", call_id=record.call_id, budget_remaining=self.remaining_budget)
        else:
            self.metrics.record_skipped(record)
            self._event(state, call_id=record.call_id, budget_remaining=self.remaining_budget)
        return record

    def reconcile(self, call_id: str, *, actual_cost: float) -> CostCallRecord:
        record = self.records[call_id]
        record.actual_cost = actual_cost
        record.budget_state = "reconciled"
        if actual_cost < record.estimated_cost:
            self.remaining_budget += record.estimated_cost - actual_cost
        record.budget_remaining = self.remaining_budget
        self.metrics.record_executed(record)
        self._event("reconciled", call_id=call_id, budget_remaining=self.remaining_budget)
        return record

    def mark_incomplete_usage(self, call_id: str) -> None:
        self._event("incomplete_usage", call_id=call_id, budget_remaining=self.remaining_budget)

    def _event(self, state: str, **fields: Any) -> None:
        event = {
            "state": state,
            "run_id": self.run_id,
            "job_id": self.job_id,
        }
        event.update(fields)
        self.budget_events.append(event)


def observe_tool_call(
    *,
    recorder: Optional[AgentTraceRecorder],
    tool_name: str,
    allowed: bool,
    argument_validation: str = "passed",
    started_at: Optional[float] = None,
    result: Any = None,
    api_error_class: Optional[str] = None,
    nested_shape_warnings: Optional[List[str]] = None,
) -> None:
    if recorder is None:
        return
    latency_ms = (time.perf_counter() - started_at) * 1000 if started_at else 0.0
    recorder.tool_call(
        tool_name,
        allowed=allowed,
        argument_validation=argument_validation,
        latency_ms=latency_ms,
        result_size=_count_result(result),
        api_error_class=api_error_class,
        nested_shape_warnings=nested_shape_warnings or [],
    )


def tool_nested_shape_warnings(tool_name: str, result: Any) -> List[str]:
    if tool_name == "search_flows" and isinstance(result, list):
        if any(isinstance(item, dict) and "flow" not in item for item in result):
            return ["flow_missing_wrapper"]
    if tool_name == "deep_dive_ip" and isinstance(result, dict):
        flows = result.get("flows") or []
        if any(isinstance(item, dict) and "flow" not in item for item in flows):
            return ["flow_missing_wrapper"]
    return []


def attach_sentry_ai_context(
    *,
    run_id: Optional[str] = None,
    job_id: Optional[str] = None,
    agent: Optional[str] = None,
    trace_id: Optional[str] = None,
    provider: Optional[str] = None,
    budget_state: Optional[str] = None,
    tool_name: Optional[str] = None,
    evidence_count: Optional[int] = None,
) -> None:
    try:
        import sentry_sdk
    except Exception:
        return

    sentry_sdk.set_context(
        "wiremind_ai",
        {
            "run_id": run_id,
            "job_id": job_id,
            "agent": agent,
            "trace_id": trace_id,
            "provider": provider,
            "budget_state": budget_state,
            "tool_name": tool_name,
            "evidence_count": evidence_count,
        },
    )


def timed() -> float:
    return time.perf_counter()


def _normalize_severity(value: Any) -> str:
    if isinstance(value, FindingSeverity):
        return value.value
    normalized = str(value or FindingSeverity.LOW.value).upper()
    if normalized not in FindingSeverity._value2member_map_:
        return FindingSeverity.LOW.value
    return normalized


def _bounded_float(value: Any) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, min(1.0, parsed))


def _coerce_evidence_refs(items: List[EvidenceRef | Dict[str, Any]]) -> List[EvidenceRef]:
    return [item if isinstance(item, EvidenceRef) else EvidenceRef(**item) for item in items]


def _coerce_mitre_refs(items: List[MITRERef | Dict[str, Any]]) -> List[MITRERef]:
    return [item if isinstance(item, MITRERef) else MITRERef(**item) for item in items]


def _coerce_tool_trace(value: Optional[ToolTraceSummary | Dict[str, Any]]) -> ToolTraceSummary:
    if value is None:
        return ToolTraceSummary()
    if isinstance(value, ToolTraceSummary):
        return value
    return ToolTraceSummary(**value)


def _default_evidence_refs(finding: Dict[str, Any]) -> List[EvidenceRef]:
    finding_type = str(finding.get("type") or "finding").lower()
    for key in ("query", "sni", "host", "src_ip", "dest_ip", "cipher", "user_agent"):
        value = finding.get(key)
        if value:
            return [
                EvidenceRef(
                    kind=finding_type.split("_", 1)[0],
                    ref=f"{key}:{_short_ref(value)}",
                    summary=str(finding.get("details") or finding.get("description") or finding_type),
                )
            ]
    return [EvidenceRef(kind=finding_type, ref=f"{finding_type}:derived", summary=finding.get("description"))]


def _default_mitre_refs(finding: Dict[str, Any]) -> List[MITRERef]:
    if finding.get("mitre_attack_id"):
        return [MITRERef(technique_id=str(finding["mitre_attack_id"]))]

    mapping = {
        "DNS_DGA_SUSPICION": MITRERef(technique_id="T1568.002", tactic="command-and-control", name="Domain Generation Algorithms"),
        "DNS_TUNNEL_SUSPICION": MITRERef(technique_id="T1071.004", tactic="command-and-control", name="DNS"),
        "DNS_NXDOMAIN": MITRERef(technique_id="T1071.004", tactic="command-and-control", name="DNS"),
        "TLS_WEAK_CIPHER": MITRERef(technique_id="T1573.001", tactic="command-and-control", name="Symmetric Cryptography"),
        "TLS_MALICIOUS_SNI": MITRERef(technique_id="T1573", tactic="command-and-control", name="Encrypted Channel"),
        "HTTP_CLI_AGENT": MITRERef(technique_id="T1071.001", tactic="command-and-control", name="Web Protocols"),
        "HTTP_MALICIOUS_HOST": MITRERef(technique_id="T1071.001", tactic="command-and-control", name="Web Protocols"),
        "LATERAL_MOVEMENT_SMB": MITRERef(technique_id="T1021.002", tactic="lateral-movement", name="SMB/Windows Admin Shares"),
        "FLOW_MALICIOUS_DESTINATION": MITRERef(technique_id="T1105", tactic="command-and-control", name="Ingress Tool Transfer"),
        "C2_BEACONING": MITRERef(technique_id="T1071.001", tactic="command-and-control", name="Web Protocols"),
    }
    ref = mapping.get(str(finding.get("type")))
    return [ref] if ref else []


def _short_ref(value: Any) -> str:
    text = str(value)
    return text if len(text) <= 64 else text[:61] + "..."


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            normalized = str(key).lower()
            if normalized in {"payload", "evidence", "raw_prompt", "raw_query"}:
                redacted[key] = "[redacted]"
            elif normalized.endswith("path") and isinstance(item, str):
                redacted[key] = PurePath(item.replace("\\", "/")).name
            else:
                redacted[key] = _redact(item)
        return redacted
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, str):
        if _SECRET_WORD_RE.search(value):
            return "[redacted]"
        value = _SECRET_RE.sub(r"\1=[redacted]", value)
        value = _PATH_RE.sub(lambda match: PurePath(match.group(0)).name, value)
        return value
    return value


def _count_result(value: Any) -> int:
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


def _finding_signature(finding: Dict[str, Any]) -> str:
    refs = finding.get("evidence_refs") or []
    first_ref = ""
    if refs:
        first_ref = refs[0].get("ref", "") if isinstance(refs[0], dict) else str(refs[0])
    return f"{finding.get('type')}:{first_ref}"


def _first_expected_for_type(expected_by_type: Dict[str, List[Dict[str, Any]]], finding_type: str) -> Optional[Dict[str, Any]]:
    values = expected_by_type.get(finding_type) or []
    return values[0] if values else None


def _is_duplicate(predicted: List[Dict[str, Any]], finding: Dict[str, Any]) -> bool:
    signature = _finding_signature(finding)
    return sum(1 for item in predicted if _finding_signature(item) == signature) > 1 and predicted.index(finding) != 0


def _agent_class(agent: str) -> str:
    if "DNS" in agent:
        return "dns"
    if "TLS" in agent:
        return "tls"
    if "HTTP" in agent:
        return "http"
    if "Lateral" in agent:
        return "lateral"
    if "Beacon" in agent:
        return "beacon"
    return "generic"
