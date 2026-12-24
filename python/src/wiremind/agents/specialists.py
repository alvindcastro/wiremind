import ipaddress
from typing import Dict, Any, List, Optional
from wiremind.agents.dns_names import classify_name
from wiremind.client import WiremindClient
from wiremind.state import ForensicsState
from wiremind.knowledge.consultant import SecurityConsultant
from wiremind import tracing
from wiremind.ai_observability import attach_sentry_ai_context, normalize_findings, recorder_from_state


def _finish_findings(agent: str, state: ForensicsState, findings: List[Dict[str, Any]], recorder):
    recorder.decision("emit_findings", {"finding_count": len(findings)})
    return normalize_findings(findings, state=state, agent=agent, recorder=recorder)


def _seen_in(event: Dict[str, Any]) -> Dict[str, Any]:
    """Where and when a protocol event was captured."""
    return {"flow_id": event.get("flow_id"), "timestamp": event.get("timestamp")}


def _seen_in_flow(enriched: Dict[str, Any]) -> Dict[str, Any]:
    flow = enriched.get("flow", {})
    return {"flow_id": enriched.get("flow_id"), "timestamp": flow.get("start_time")}


_SUSPICIOUS_NAMES = {
    "generated": {"type": "DNS_DGA_SUSPICION", "confidence": 0.7, "details": "Domain name looks randomly generated"},
    "encoded": {"type": "DNS_TUNNEL_SUSPICION", "confidence": 0.6, "details": "Subdomain looks like encoded data"},
}


class DNSAgent:
    def __init__(self, client: WiremindClient, consultant: Optional[SecurityConsultant] = None):
        self.client = client
        self.consultant = consultant

    async def run(self, state: ForensicsState) -> Dict[str, Any]:
        """
        Analyzes DNS logs for potential threats.
        """
        recorder = recorder_from_state(state, "DNSAgent")
        attach_sentry_ai_context(run_id=state.get("run_id"), job_id=state.get("job_id"), trace_id=state.get("trace_id"), agent="DNSAgent")
        recorder.reason("analyze_dns_records")
        with tracing.start_span("specialist_agent", {"agent": "DNSAgent"}) as span:
            dns_logs = await self.client.get_dns(job_id=state.get("job_id"))
            recorder.observation("dns_records_loaded", {"count": len(dns_logs)})
            findings = []
            reported = set()

            # API returns EnrichedDNSEvent: {"event": {"questions": [{"name": ...}], "rcode": ..., ...}, ...}
            for log in dns_logs:
                event = log.get("event", {})
                rcode = event.get("rcode", "")
                questions = event.get("questions") or []

                for q in questions:
                    query = q.get("name", "")

                    # A lookup and its response repeat the same name.
                    kind = None if query.lower() in reported else classify_name(query)
                    if kind:
                        reported.add(query.lower())
                        finding = {
                            "agent": "DNSAgent",
                            **_seen_in(event),
                            "query": query,
                            "severity": "HIGH",
                            **_SUSPICIOUS_NAMES[kind],
                        }
                        finding["description"] = f"{finding['details']}: {query}"
                        if self.consultant:
                            finding["mitre_context"] = self.consultant.search_mitre(f"{finding['details']} {query}", k=1)
                        findings.append(finding)

                # Check for NXDOMAIN
                # Evidence stored before 2026-12-24 uses the long name.
                if rcode in ("NXDOMAIN", "Non-Existent Domain"):
                    first_query = questions[0].get("name", "") if questions else ""
                    findings.append({
                        "agent": "DNSAgent",
                        **_seen_in(event),
                        "type": "DNS_NXDOMAIN",
                        "query": first_query,
                        "confidence": 0.5,
                        "severity": "MEDIUM",
                        "description": f"Query resulted in NXDOMAIN: {first_query}",
                        "details": "Query resulted in NXDOMAIN"
                    })

            span.set_attribute("finding.count", len(findings))
            findings = _finish_findings("DNSAgent", state, findings, recorder)
            return {"findings": findings}

class TLSAgent:
    def __init__(self, client: WiremindClient, consultant: Optional[SecurityConsultant] = None):
        self.client = client
        self.consultant = consultant

    async def run(self, state: ForensicsState) -> Dict[str, Any]:
        """
        Analyzes TLS handshakes for anomalies.
        """
        recorder = recorder_from_state(state, "TLSAgent")
        attach_sentry_ai_context(run_id=state.get("run_id"), job_id=state.get("job_id"), trace_id=state.get("trace_id"), agent="TLSAgent")
        recorder.reason("analyze_tls_handshakes")
        with tracing.start_span("specialist_agent", {"agent": "TLSAgent"}) as span:
            tls_logs = await self.client.get_tls(job_id=state.get("job_id"))
            recorder.observation("tls_records_loaded", {"count": len(tls_logs)})
            findings = []

        # API returns EnrichedTLSEvent: {"event": {"sni": ..., "cipher_suites": [...], ...}, ...}
            for log in tls_logs:
                event = log.get("event", {})
                sni = event.get("sni", "")
                cipher_suites = event.get("cipher_suites") or []

                for cipher in cipher_suites:
                    if "RC4" in cipher:
                        findings.append({
                            "agent": "TLSAgent",
                            **_seen_in(event),
                            "type": "TLS_WEAK_CIPHER",
                            "sni": sni,
                            "cipher": cipher,
                            "confidence": 0.9,
                            "severity": "HIGH",
                            "description": f"Weak cipher detected: {cipher} for {sni}",
                            "details": "Weak/deprecated cipher suite detected"
                        })

                # Check IOC threat hit on SNI
                sni_threat = log.get("sni_threat") or {}
                if sni_threat.get("is_malicious"):
                    findings.append({
                        "agent": "TLSAgent",
                        **_seen_in(event),
                        "type": "TLS_MALICIOUS_SNI",
                        "sni": sni,
                        "confidence": 0.95,
                        "severity": "CRITICAL",
                        "description": f"SNI matched threat intel: {sni}",
                        "details": f"Threat score: {sni_threat.get('threat_score', 0)}"
                    })

            span.set_attribute("finding.count", len(findings))
            findings = _finish_findings("TLSAgent", state, findings, recorder)
            return {"findings": findings}

class HTTPAgent:
    def __init__(self, client: WiremindClient, consultant: Optional[SecurityConsultant] = None):
        self.client = client
        self.consultant = consultant

    async def run(self, state: ForensicsState) -> Dict[str, Any]:
        """
        Analyzes HTTP requests for suspicious patterns.
        """
        recorder = recorder_from_state(state, "HTTPAgent")
        attach_sentry_ai_context(run_id=state.get("run_id"), job_id=state.get("job_id"), trace_id=state.get("trace_id"), agent="HTTPAgent")
        recorder.reason("analyze_http_requests")
        with tracing.start_span("specialist_agent", {"agent": "HTTPAgent"}) as span:
            http_logs = await self.client.get_http(job_id=state.get("job_id"))
            recorder.observation("http_records_loaded", {"count": len(http_logs)})
            findings = []

        # API returns EnrichedHTTPEvent: {"event": {"user_agent": ..., "host": ..., "method": ..., "url": ...}, ...}
            for log in http_logs:
                event = log.get("event", {})
                ua = event.get("user_agent", "")
                host = event.get("host", "")

                # Unusual User-Agent strings
                if ua and ("python-requests" in ua.lower() or "curl" in ua.lower()):
                    findings.append({
                        "agent": "HTTPAgent",
                        **_seen_in(event),
                        "type": "HTTP_CLI_AGENT",
                        "user_agent": ua,
                        "confidence": 0.4,
                        "severity": "LOW",
                        "description": f"CLI agent detected: {ua}",
                        "details": f"Command-line client detected: {ua}"
                    })

                # Check IOC threat hit on host
                host_threat = log.get("host_threat") or {}
                if host_threat.get("is_malicious"):
                    findings.append({
                        "agent": "HTTPAgent",
                        **_seen_in(event),
                        "type": "HTTP_MALICIOUS_HOST",
                        "host": host,
                        "confidence": 0.95,
                        "severity": "CRITICAL",
                        "description": f"HTTP host matched threat intel: {host}",
                        "details": f"Threat score: {host_threat.get('threat_score', 0)}"
                    })

            span.set_attribute("finding.count", len(findings))
            findings = _finish_findings("HTTPAgent", state, findings, recorder)
            return {"findings": findings}

_SMB_RPC_PORTS = (445, 135, 139)
_INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def _is_internal(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in _INTERNAL_NETWORKS)


class LateralMovementAgent:
    def __init__(self, client: WiremindClient, consultant: Optional[SecurityConsultant] = None):
        self.client = client
        self.consultant = consultant

    async def run(self, state: ForensicsState) -> Dict[str, Any]:
        """
        Analyzes internal flows for lateral movement signatures.
        """
        recorder = recorder_from_state(state, "LateralMovementAgent")
        attach_sentry_ai_context(run_id=state.get("run_id"), job_id=state.get("job_id"), trace_id=state.get("trace_id"), agent="LateralMovementAgent")
        recorder.reason("analyze_lateral_movement_flows")
        with tracing.start_span("specialist_agent", {"agent": "LateralMovementAgent"}) as span:
            flows = await self.client.get_flows(job_id=state.get("job_id"))
            recorder.observation("flow_records_loaded", {"count": len(flows)})
            findings = []

            # Flows store their two ends in sorted order, so either one can be the
            # server or the known-bad address.
            smb = {}
            for enriched in flows:
                flow = enriched.get("flow", {})
                ends = [
                    (flow.get("src_ip", ""), flow.get("src_port"), enriched.get("src_threat")),
                    (flow.get("dst_ip", ""), flow.get("dst_port"), enriched.get("dst_threat")),
                ]

                for (peer, _, _), (server, port, _) in (ends, ends[::-1]):
                    if port in _SMB_RPC_PORTS and _is_internal(peer) and _is_internal(server):
                        smb.setdefault((peer, server, port), []).append(enriched)
                        break

                for (peer, _, _), (address, _, threat) in (ends, ends[::-1]):
                    if threat and threat.get("is_malicious"):
                        findings.append({
                            "agent": "LateralMovementAgent",
                            **_seen_in_flow(enriched),
                            "type": "FLOW_MALICIOUS_DESTINATION",
                            "src_ip": peer,
                            "dest_ip": address,
                            "confidence": 0.9,
                            "severity": "HIGH",
                            "description": f"Traffic with known-bad address {address} from {peer}",
                            "details": f"Threat score: {threat.get('threat_score', 0)}"
                        })

            # Windows clients use these ports all day, so one connection says little.
            # Each pair of hosts is reported once per port, at low severity.
            for (client, server, port), seen in smb.items():
                count = f"{len(seen)} connection{'s' if len(seen) > 1 else ''}"
                findings.append({
                    "agent": "LateralMovementAgent",
                    **_seen_in_flow(seen[0]),
                    "type": "LATERAL_MOVEMENT_SMB",
                    "src_ip": client,
                    "dest_ip": server,
                    "confidence": 0.3,
                    "severity": "LOW",
                    "description": f"Internal SMB/RPC traffic: {client} to {server} port {port} ({count})",
                    "details": f"{count} to port {port}"
                })

            span.set_attribute("finding.count", len(findings))
            findings = _finish_findings("LateralMovementAgent", state, findings, recorder)
            return {"findings": findings}

class BeaconingAgent:
    def __init__(self, client: WiremindClient, consultant: Optional[SecurityConsultant] = None):
        self.client = client
        self.consultant = consultant

    async def run(self, state: ForensicsState) -> Dict[str, Any]:
        """
        Validates beaconing scores from the Go engine.
        """
        recorder = recorder_from_state(state, "BeaconingAgent")
        attach_sentry_ai_context(run_id=state.get("run_id"), job_id=state.get("job_id"), trace_id=state.get("trace_id"), agent="BeaconingAgent")
        recorder.reason("analyze_beaconing_scores")
        with tracing.start_span("specialist_agent", {"agent": "BeaconingAgent"}) as span:
            flows = await self.client.get_flows(job_id=state.get("job_id"))
            recorder.observation("flow_records_loaded", {"count": len(flows)})
            findings = []

        # API returns EnrichedFlow: top-level "is_beacon", "beacon_interval_s", "beacon_jitter"
        # nested flow data under "flow" key
            for enriched in flows:
                if enriched.get("is_beacon"):
                    flow = enriched.get("flow", {})
                    src_ip = flow.get("src_ip", "")
                    dst_ip = flow.get("dst_ip", "")
                    interval = enriched.get("beacon_interval_s", 0)
                    jitter = enriched.get("beacon_jitter", 0)
                    # Lower jitter = more regular = higher confidence
                    confidence = max(0.5, 1.0 - jitter) if jitter else 0.8
                    findings.append({
                        "agent": "BeaconingAgent",
                        **_seen_in_flow(enriched),
                        "type": "C2_BEACONING",
                        "src_ip": src_ip,
                        "dest_ip": dst_ip,
                        "confidence": round(confidence, 2),
                        "severity": "HIGH",
                        "description": f"C2 Beaconing detected between {src_ip} and {dst_ip} (interval={interval:.1f}s, jitter={jitter:.2f})",
                        "details": f"Mean interval: {interval:.1f}s, jitter coefficient: {jitter:.2f}"
                    })

            span.set_attribute("finding.count", len(findings))
            findings = _finish_findings("BeaconingAgent", state, findings, recorder)
            return {"findings": findings}
