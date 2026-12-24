import asyncio
import argparse
import sys
import os
from typing import Optional
from wiremind.client import WiremindClient
from wiremind.agents.orchestrator import Orchestrator
from wiremind.state import ForensicsState
from wiremind.logger import configure_logger, get_logger
from wiremind.tracing import configure_tracing

logger = get_logger("wiremind.main")

async def run_analysis(base_url: str, job_id: Optional[str] = None):
    """
    Run a full forensics analysis using the AI orchestrator.
    """
    configure_logger()
    configure_tracing()
    client = WiremindClient(base_url)
    orchestrator = Orchestrator(client)

    logger.info("starting_ai_analysis", api_url=base_url, job_id=job_id)
    
    try:
        # Run the orchestrator
        initial_state = ForensicsState(
            findings=[], flows=[], current_task="initial_analysis", evidence={}, next_steps=[], summary=""
        )
        if job_id:
            initial_state["job_id"] = job_id
        final_state = await orchestrator.run(initial_state)
        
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

    if not job_id:
        logger.info("findings_not_stored", reason="pass --job-id to store findings with their job")
        return
    try:
        await client.save_findings(job_id, {
            "run_id": final_state["run_id"],
            "findings": final_state["findings"],
            "summary": final_state["summary"],
            "attack_chain": final_state["evidence"].get("attack_chain"),
        })
    except Exception as e:
        logger.error("findings_not_saved", job_id=job_id, error=str(e))
        sys.exit(1)
    logger.info("findings_saved", job_id=job_id, run_id=final_state["run_id"])

def main():
    parser = argparse.ArgumentParser(description="Wiremind AI Forensics CLI")
    parser.add_argument("--url", default=os.environ.get("WIREMIND_API_URL", "http://localhost:8765"), help="Wiremind API base URL")

    parser.add_argument("--job-id", default=os.environ.get("WIREMIND_JOB_ID"), help="Analyze one capture; default is evidence from all jobs")

    args = parser.parse_args()

    asyncio.run(run_analysis(args.url, args.job_id or None))

if __name__ == "__main__":
    main()
