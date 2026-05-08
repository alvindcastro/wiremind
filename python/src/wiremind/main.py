import asyncio
import argparse
import sys
import os
from wiremind.client import WiremindClient
from wiremind.agents.orchestrator import Orchestrator
from wiremind.state import ForensicsState
from wiremind.logger import configure_logger, get_logger
from wiremind.tracing import configure_tracing

logger = get_logger("wiremind.main")

async def run_analysis(base_url: str):
    """
    Run a full forensics analysis using the AI orchestrator.
    """
    configure_logger()
    configure_tracing()
    client = WiremindClient(base_url)
    orchestrator = Orchestrator(client)

    logger.info("starting_ai_analysis", api_url=base_url)
    
    try:
        # Run the orchestrator
        final_state = await orchestrator.run()
        
        logger.info("analysis_complete", findings_count=len(final_state['findings']))
        
        for finding in final_state['findings']:
            severity = finding.get('severity', 'UNKNOWN')
            agent = finding.get('agent', 'Unknown')
            description = finding.get('description', 'No description')
            logger.info(
                "finding_detected",
                run_id=final_state.get("run_id"),
                finding_id=finding.get("finding_id"),
                severity=severity,
                agent=agent,
                description=description,
                budget_state=(final_state.get("cost_summary") or {}).get("budget_state"),
            )
            
    except Exception as e:
        logger.error("analysis_failed", error=str(e))
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description="Wiremind AI Forensics CLI")
    parser.add_argument("--url", default=os.environ.get("WIREMIND_API_URL", "http://localhost:8765"), help="Wiremind API base URL")

    args = parser.parse_args()

    asyncio.run(run_analysis(args.url))

if __name__ == "__main__":
    main()
