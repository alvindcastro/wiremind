import os

import httpx
from typing import List, Dict, Any, Optional
from wiremind import tracing
from wiremind.logger import get_logger

logger = get_logger("wiremind.client")

# The API returns 100 records unless asked for more, which hides evidence from
# the agents on all but the smallest captures.
DEFAULT_LIMIT = 10_000

class WiremindClient:
    def __init__(self, base_url: str = "http://localhost:8765"):
        self.base_url = f"{base_url.rstrip('/')}/api/v1"
        self.client = httpx.AsyncClient(timeout=30.0)
        # Sentry removes variables called "api_key" from crash reports.
        api_key = os.environ.get("WIREMIND_API_KEY", "").strip()
        if api_key:
            self.client.headers["Authorization"] = f"Bearer {api_key}"

    async def close(self):
        await self.client.aclose()

    async def _get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Any:
        with tracing.start_span(
            f"wiremind_api.{endpoint}",
            {
                "http.request.method": "GET",
                "http.route": f"/api/v1/{endpoint}",
            },
        ) as span:
            response = await self.client.get(
                f"{self.base_url}/{endpoint}",
                params={k: v for k, v in (params or {}).items() if v is not None},
                headers=tracing.trace_headers(),
            )
            span.set_attribute("http.response.status_code", response.status_code)
            response.raise_for_status()
            return response.json()

    async def _get_evidence(
        self, endpoint: str, job_id: Optional[str], limit: int
    ) -> List[Dict[str, Any]]:
        records = await self._get(endpoint, {"job_id": job_id, "limit": limit})
        if len(records) >= limit:
            logger.warning("evidence_truncated", endpoint=endpoint, job_id=job_id, limit=limit)
        return records

    async def get_flows(self, job_id: Optional[str] = None, limit: int = DEFAULT_LIMIT) -> List[Dict[str, Any]]:
        return await self._get_evidence("flows", job_id, limit)

    async def get_dns(self, job_id: Optional[str] = None, limit: int = DEFAULT_LIMIT) -> List[Dict[str, Any]]:
        return await self._get_evidence("dns", job_id, limit)

    async def get_http(self, job_id: Optional[str] = None, limit: int = DEFAULT_LIMIT) -> List[Dict[str, Any]]:
        return await self._get_evidence("http", job_id, limit)

    async def get_tls(self, job_id: Optional[str] = None, limit: int = DEFAULT_LIMIT) -> List[Dict[str, Any]]:
        return await self._get_evidence("tls", job_id, limit)

    async def get_icmp(self, job_id: Optional[str] = None, limit: int = DEFAULT_LIMIT) -> List[Dict[str, Any]]:
        return await self._get_evidence("icmp", job_id, limit)

    async def save_findings(self, job_id: str, run: Dict[str, Any]) -> None:
        """Store one analysis run. Saving the same run_id again replaces it."""
        with tracing.start_span(
            "wiremind_api.save_findings",
            {"http.request.method": "POST", "http.route": "/api/v1/jobs/{id}/findings"},
        ) as span:
            response = await self.client.post(
                f"{self.base_url}/jobs/{job_id}/findings", json=run, headers=tracing.trace_headers()
            )
            span.set_attribute("http.response.status_code", response.status_code)
            response.raise_for_status()

    async def get_stats(self, job_id: Optional[str] = None) -> Dict[str, Any]:
        return await self._get("stats", {"job_id": job_id})
