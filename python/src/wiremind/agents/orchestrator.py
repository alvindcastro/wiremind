import uuid
from typing import Dict, Any, List, Optional, Literal, Annotated, TypedDict
from langchain_core.messages import BaseMessage, HumanMessage, AIMessage, SystemMessage
from langgraph.graph import StateGraph, END
from wiremind.state import ForensicsState
from wiremind.client import WiremindClient
from wiremind.agents.specialists import DNSAgent, TLSAgent, HTTPAgent, LateralMovementAgent, BeaconingAgent
from wiremind.agents.correlation import AttackChainConstructor
from wiremind.agents.reporting import SummaryGenerator
from wiremind.knowledge.consultant import SecurityConsultant
from wiremind import tracing
from wiremind.ai_observability import attach_sentry_ai_context

class Orchestrator:
    """
    Main LangGraph-based Orchestrator for Wiremind.
    It coordinates between specialists and manages the analysis flow.
    """
    def __init__(self, client: WiremindClient, consultant: Optional[SecurityConsultant] = None):
        self.client = client
        self.consultant = consultant
        self.dns_agent = DNSAgent(client, consultant)
        self.tls_agent = TLSAgent(client, consultant)
        self.http_agent = HTTPAgent(client, consultant)
        self.lateral_agent = LateralMovementAgent(client, consultant)
        self.beacon_agent = BeaconingAgent(client, consultant)
        self.correlation_agent = AttackChainConstructor()
        self.reporting_agent = SummaryGenerator()

    def _should_continue(self, state: ForensicsState) -> Literal["dns", "tls", "http", "lateral", "beacon", "end"]:
        """
        Routing logic for the graph. In a real LLM implementation, 
        this would be a decision by the Supervisor LLM.
        """
        # Current logic: execute agents in sequence for complete analysis
        # In the future, this will be dynamic based on findings
        
        # Simple sequence control using a temporary list in state (if we had one)
        # For now, let's look at what's missing in findings
        if not any(f.get("type").startswith("DNS") for f in state["findings"]):
            return "dns"
        if not any(f.get("type").startswith("TLS") for f in state["findings"]):
            return "tls"
        if not any(f.get("type").startswith("HTTP") for f in state["findings"]):
            return "http"
        if not any(f.get("type").startswith("LATERAL") for f in state["findings"]):
            return "lateral"
        if not any(f.get("type").startswith("C2") for f in state["findings"]):
            return "beacon"
        
        return "end"

    def _specialist_update(self, state: ForensicsState, result: Dict[str, Any]) -> Dict[str, Any]:
        # Return only the new findings: ForensicsState.findings has an additive
        # reducer, so returning the accumulated list doubles it at every node.
        return {"findings": result["findings"], "agent_trace": state["agent_trace"]}

    async def call_dns(self, state: ForensicsState) -> Dict[str, Any]:
        with tracing.start_span("dns_agent", {"agent": "DNSAgent"}) as span:
            result = await self.dns_agent.run(state)
            span.set_attribute("finding.count", len(result["findings"]))
        return self._specialist_update(state, result)

    async def call_tls(self, state: ForensicsState) -> Dict[str, Any]:
        with tracing.start_span("tls_agent", {"agent": "TLSAgent"}) as span:
            result = await self.tls_agent.run(state)
            span.set_attribute("finding.count", len(result["findings"]))
        return self._specialist_update(state, result)

    async def call_http(self, state: ForensicsState) -> Dict[str, Any]:
        with tracing.start_span("http_agent", {"agent": "HTTPAgent"}) as span:
            result = await self.http_agent.run(state)
            span.set_attribute("finding.count", len(result["findings"]))
        return self._specialist_update(state, result)

    async def call_lateral(self, state: ForensicsState) -> Dict[str, Any]:
        with tracing.start_span("lateral_agent", {"agent": "LateralMovementAgent"}) as span:
            result = await self.lateral_agent.run(state)
            span.set_attribute("finding.count", len(result["findings"]))
        return self._specialist_update(state, result)

    async def call_beacon(self, state: ForensicsState) -> Dict[str, Any]:
        with tracing.start_span("beacon_agent", {"agent": "BeaconingAgent"}) as span:
            result = await self.beacon_agent.run(state)
            span.set_attribute("finding.count", len(result["findings"]))
        return self._specialist_update(state, result)

    async def call_correlation(self, state: ForensicsState) -> Dict[str, Any]:
        with tracing.start_span("correlation", {"finding.count": len(state["findings"])}) as span:
            chain = self.correlation_agent.construct(state["findings"])
            span.set_attribute("chain.nodes", len(chain.nodes))
            span.set_attribute("chain.edges", len(chain.edges))
        return {"evidence": {**state["evidence"], "attack_chain": chain.model_dump()}}

    async def call_reporting(self, state: ForensicsState) -> Dict[str, Any]:
        # Re-construct chain from evidence if needed, or we could pass it in state
        from wiremind.agents.correlation import AttackChain
        chain = AttackChain(**state["evidence"]["attack_chain"])
        return {"summary": self.reporting_agent.generate_summary(chain)}

    def create_graph(self):
        """Creates the LangGraph workflow."""
        workflow = StateGraph(ForensicsState)

        # Define nodes
        workflow.add_node("dns", self.call_dns)
        workflow.add_node("tls", self.call_tls)
        workflow.add_node("http", self.call_http)
        workflow.add_node("lateral", self.call_lateral)
        workflow.add_node("beacon", self.call_beacon)
        workflow.add_node("correlation", self.call_correlation)
        workflow.add_node("reporting", self.call_reporting)

        # Build graph
        workflow.set_entry_point("dns") # Start with DNS usually
        
        workflow.add_edge("dns", "tls")
        workflow.add_edge("tls", "http")
        workflow.add_edge("http", "lateral")
        workflow.add_edge("lateral", "beacon")
        workflow.add_edge("beacon", "correlation")
        workflow.add_edge("correlation", "reporting")
        workflow.add_edge("reporting", END)

        return workflow.compile()

    async def run(self, initial_state: Optional[ForensicsState] = None) -> ForensicsState:
        """Executes the orchestrator graph."""
        if initial_state is None:
            initial_state = ForensicsState(
                findings=[],
                flows=[],
                current_task="initial_analysis",
                evidence={},
                next_steps=[],
                summary=""
            )
        initial_state.setdefault("run_id", str(uuid.uuid4()))
        initial_state.setdefault("agent_trace", [])
        initial_state.setdefault("cost_summary", {})
        
        with tracing.start_span("orchestrator_run", {
            "run.id": initial_state.get("run_id"),
            "job.id": initial_state.get("job_id"),
            "trace.id": initial_state.get("trace_id"),
        }) as span:
            attach_sentry_ai_context(
                run_id=initial_state.get("run_id"),
                job_id=initial_state.get("job_id"),
                trace_id=initial_state.get("trace_id"),
                agent="orchestrator",
            )
            # Initial data fetch
            if not initial_state.get("flows"):
                try:
                    initial_state["flows"] = await self.client.get_flows(
                        job_id=initial_state.get("job_id")
                    )
                except Exception:
                    pass

            app = self.create_graph()
            final_state = await app.ainvoke(initial_state)
            span.set_attribute("finding.count", len(final_state.get("findings", [])))
            return final_state
