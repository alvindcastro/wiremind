import httpx
from typing import List, Dict, Any, Optional
from wiremind import tracing

class WiremindClient:
    def __init__(self, base_url: str = "http://localhost:8765"):
        self.base_url = f"{base_url.rstrip('/')}/api/v1"
        self.client = httpx.AsyncClient(timeout=30.0)

    async def close(self):
        await self.client.aclose()

    async def _get(self, endpoint: str) -> Any:
        with tracing.start_span(
            f"wiremind_api.{endpoint}",
            {
                "http.request.method": "GET",
                "http.route": f"/api/v1/{endpoint}",
            },
        ) as span:
            response = await self.client.get(
                f"{self.base_url}/{endpoint}",
                headers=tracing.trace_headers(),
            )
            span.set_attribute("http.response.status_code", response.status_code)
            response.raise_for_status()
            return response.json()

    async def get_flows(self) -> List[Dict[str, Any]]:
        return await self._get("flows")

    async def get_dns(self) -> List[Dict[str, Any]]:
        return await self._get("dns")

    async def get_http(self) -> List[Dict[str, Any]]:
        return await self._get("http")

    async def get_tls(self) -> List[Dict[str, Any]]:
        return await self._get("tls")

    async def get_icmp(self) -> List[Dict[str, Any]]:
        return await self._get("icmp")

    async def get_stats(self) -> Dict[str, Any]:
        return await self._get("stats")
