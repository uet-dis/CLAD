"""Health check routes — verify all ONAP components server-side (no CORS)"""
from __future__ import annotations
import asyncio
import structlog
import httpx
from fastapi import APIRouter
from pydantic import BaseModel
from app.lib.onap_client import _basic_auth
from app.config import get_settings

log = structlog.get_logger()
router = APIRouter(prefix="/health", tags=["health"])


class ComponentHealth(BaseModel):
    name: str
    url: str
    status: str          # ok | warn | error
    status_code: int
    detail: str
    critical: bool


class HealthReport(BaseModel):
    total: int
    ok: int
    warn: int
    error: int
    components: list[ComponentHealth]


async def _check(
    client: httpx.AsyncClient,
    name: str,
    url: str,
    headers: dict,
    critical: bool,
    ok_codes: set[int] | None = None,
    warn_codes: set[int] | None = None,
) -> ComponentHealth:
    _ok_codes   = ok_codes   or set(range(200, 300))
    _warn_codes = warn_codes or {301, 302, 303, 307, 308}

    try:
        resp = await asyncio.wait_for(
            client.get(
                url, headers=headers,
                follow_redirects=False,
            ),
            timeout=6.0,   # hard wall-clock deadline per check
        )
        code = resp.status_code

        if code in _ok_codes:
            status = "ok"
        elif code in _warn_codes:
            status = "warn"
        elif code == 401:
            # 401 = service alive but wrong creds → warn (not our fault, service is up)
            status = "warn"
        elif code == 404:
            status = "error" if critical else "warn"
        elif code >= 500:
            status = "error"
        else:
            status = "warn"

        detail = f"HTTP {code}"

    except (asyncio.TimeoutError, httpx.TimeoutException):
        status = "error" if critical else "warn"
        detail = "Timeout (6s)"
        code   = 0
    except httpx.ConnectError:
        status = "error" if critical else "warn"
        detail = "Connection refused"
        code   = 0
    except Exception as e:
        status = "error" if critical else "warn"
        detail = str(e)[:60]
        code   = 0

    return ComponentHealth(name=name, url=url, status=status, status_code=code, detail=detail, critical=critical)


@router.get("", response_model=HealthReport)
async def check_all():
    """Run health checks for all ONAP components in parallel (server-side, no CORS)."""
    s = get_settings()
    ip = s.onap_node_ip

    aai_h  = {
        "Authorization":   _basic_auth(s.aai_user, s.aai_password),
        "X-FromAppId":     "onap-deploy-tool",
        "X-TransactionId": "txn-health-check",
        "Accept":          "application/json",
    }
    policy_h = {"Authorization": _basic_auth(s.policy_user, s.policy_password), "Accept": "application/json"}

    # (name, url, headers, critical, ok_codes, warn_codes)
    checks = [
        # ── A&AI — inventory source-of-truth ────────────────────────────────
        ("A&AI Resources",    f"http://{ip}:{s.aai_port}/aai/v30/cloud-infrastructure/cloud-regions", aai_h, True, {200}, {400,401}),
        ("A&AI Sparky UI",    f"http://{ip}:{s.aai_sparky_port}/",                          {},     False, {200,302},      None),

        # ── Policy Framework — closed-loop decision engine ──────────────────
        ("Policy API",        f"http://{ip}:{s.policy_api_port}/policy/api/v1/healthcheck",   policy_h, True,  {200},         {401,404}),
        ("Policy PAP",        f"http://{ip}:{s.policy_pap_port}/policy/pap/v1/healthcheck",   policy_h, False, {200},         {401,404}),

        # ── DCAE — VES collector input for closed-loop ──────────────────────
        ("DCAE VES Collector", f"http://{ip}:{s.dcae_ves_port}/healthcheck",                 {},     False, {200},          {404}),

        # ── MultiCloud — K8s deployer ───────────────────────────────────────
        ("MultiCloud",        f"http://{ip}:{s.multicloud_port}/api/multicloud/v1/",        {},     False, {200},          {404}),
        ("MultiCloud K8s",    f"http://{ip}:{s.multicloud_k8s_port}/v1/healthcheck",        {},     True,  {200},          None),
    ]

    async with httpx.AsyncClient(verify=False) as client:
        results = await asyncio.gather(*[
            _check(client, name, url, headers, critical, ok_codes or None, warn_codes or None)
            for name, url, headers, critical, ok_codes, warn_codes in checks
        ])

    ok    = sum(1 for r in results if r.status == "ok")
    warn  = sum(1 for r in results if r.status == "warn")
    error = sum(1 for r in results if r.status == "error")

    return HealthReport(total=len(results), ok=ok, warn=warn, error=error, components=list(results))


@router.get("/ping")
async def ping():
    return {"status": "ok", "service": "onap-deploy-backend"}
