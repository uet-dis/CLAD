"""
ONAP HTTP Client — async, retry, proper auth headers
All ONAP API calls go through here (never from the browser).

Scope: A&AI (inventory) + MultiCloud K8s Plugin (deployer) + Policy (closed-loop).
SDC/SO/SDNC/CDS removed — tool uses k8splugin standalone path, not SO BPMN.
"""
from __future__ import annotations
import base64
import uuid
import structlog
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from app.config import get_settings

log = structlog.get_logger()


def _basic_auth(user: str, password: str) -> str:
    """Generate correct Basic Auth header value."""
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {token}"


def _aai_headers(extra: dict | None = None) -> dict:
    s = get_settings()
    h = {
        "Authorization":   _basic_auth(s.aai_user, s.aai_password),
        "X-FromAppId":     "onap-deploy-tool",
        "X-TransactionId": str(uuid.uuid4()),  # A&AI accepts any string
        "Accept":          "application/json",
        "Content-Type":    "application/json",
    }
    if extra:
        h.update(extra)
    return h


def _policy_headers(extra: dict | None = None) -> dict:
    s = get_settings()
    h = {
        "Authorization": _basic_auth(s.policy_user, s.policy_password),
        "Accept":        "application/json",
        "Content-Type":  "application/json",
    }
    if extra:
        h.update(extra)
    return h


class OnapClient:
    """Async ONAP HTTP client. One shared instance per app lifecycle."""

    def __init__(self):
        s = get_settings()
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(s.http_timeout),
            verify=False,   # ONAP uses self-signed TLS
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
        )
        self._s = s

    # ── URL builders ─────────────────────────────────────────────────────────
    def aai_url(self, path: str)         -> str: return f"http://{self._s.onap_node_ip}:{self._s.aai_port}{path}"
    def policy_url(self, path: str)      -> str: return f"http://{self._s.onap_node_ip}:{self._s.policy_port}{path}"
    def mc_url(self, path: str)          -> str: return f"http://{self._s.onap_node_ip}:{self._s.multicloud_k8s_port}{path}"

    # ── Core request (with retry on transport errors) ─────────────────────────
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=8),
        retry=retry_if_exception_type(httpx.TransportError),
        reraise=True,
    )
    async def request(
        self, method: str, url: str, headers: dict,
        json: dict | list | None = None,
        content: bytes | None = None,
        files: dict | None = None,
    ) -> httpx.Response:
        log.info("onap_request", method=method, url=url)
        resp = await self._client.request(
            method, url, headers=headers, json=json, content=content, files=files,
        )
        log.info("onap_response", status=resp.status_code, url=url)
        return resp

    # ── A&AI ─────────────────────────────────────────────────────────────────
    async def aai_get(self, path: str) -> httpx.Response:
        return await self.request("GET", self.aai_url(path), _aai_headers())

    async def aai_put(self, path: str, json: dict) -> httpx.Response:
        return await self.request("PUT", self.aai_url(path), _aai_headers(), json=json)

    async def aai_post(self, path: str, json: dict) -> httpx.Response:
        return await self.request("POST", self.aai_url(path), _aai_headers(), json=json)

    async def aai_delete(self, path: str) -> httpx.Response:
        return await self.request("DELETE", self.aai_url(path), _aai_headers())

    # ── Policy ───────────────────────────────────────────────────────────────
    async def policy_get(self, path: str) -> httpx.Response:
        return await self.request("GET", self.policy_url(path), _policy_headers())

    async def policy_post(self, path: str, json: dict | None = None) -> httpx.Response:
        return await self.request("POST", self.policy_url(path), _policy_headers(), json=json)

    # ── MultiCloud K8s Plugin ──────────────────────────────────────────
    def _mc_headers(self) -> dict:
        return {"Content-Type": "application/json", "Accept": "application/json"}

    async def mc_get(self, path: str) -> httpx.Response:
        return await self.request("GET", self.mc_url(path), self._mc_headers())

    async def mc_post(self, path: str, json: dict | None = None) -> httpx.Response:
        return await self.request("POST", self.mc_url(path), self._mc_headers(), json=json)

    async def mc_delete(self, path: str) -> httpx.Response:
        return await self.request("DELETE", self.mc_url(path), self._mc_headers())

    async def mc_post_binary(self, path: str, content: bytes, content_type: str = "application/octet-stream") -> httpx.Response:
        h = {"Content-Type": content_type, "Accept": "application/json"}
        return await self.request("POST", self.mc_url(path), h, content=content)

    async def close(self):
        await self._client.aclose()


# ── Singleton ─────────────────────────────────────────────────────────────────
_client: OnapClient | None = None

def get_onap_client() -> OnapClient:
    global _client
    if _client is None:
        _client = OnapClient()
    return _client

async def close_onap_client():
    global _client
    if _client:
        await _client.close()
        _client = None
