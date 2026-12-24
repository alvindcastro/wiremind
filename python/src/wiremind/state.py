from typing import Annotated, List, Dict, Any, TypedDict
try:
    from typing import NotRequired
except ImportError:  # Python 3.10 local test compatibility
    from typing_extensions import NotRequired
import operator

class ForensicsState(TypedDict):
    # The current set of enriched flows being analyzed
    flows: List[Dict[str, Any]]
    
    # Findings from specialist agents (e.g., DNS, TLS, HTTP)
    findings: Annotated[List[Dict[str, Any]], operator.add]
    
    # The current task or question being investigated
    current_task: str
    
    # Evidence graph (correlations between flows/findings)
    evidence: Dict[str, Any]
    
    # Next steps for the orchestrator
    next_steps: List[str]
    
    # Final summary of the attack chain
    summary: str

    # O5 AI observability context
    run_id: NotRequired[str]
    job_id: NotRequired[str]
    trace_id: NotRequired[str]
    agent_trace: NotRequired[List[Dict[str, Any]]]
    cost_summary: NotRequired[Dict[str, Any]]
    quality_metrics: NotRequired[Dict[str, Any]]
