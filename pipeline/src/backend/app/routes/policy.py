"""
Policy Framework routes
- List/create/deploy OPA/TOSCA policies
- Closed-loop policy design
"""
from __future__ import annotations
import structlog
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from app.lib.onap_client import get_onap_client

log = structlog.get_logger()
router = APIRouter(prefix="/policy", tags=["policy"])


def _raise(resp, action: str):
    if not (200 <= resp.status_code < 300):
        try:    detail = resp.json()
        except: detail = resp.text[:300]
        raise HTTPException(status_code=resp.status_code,
                            detail={"action": action, "onap": detail})


# ── Health ────────────────────────────────────────────────────────────────────
@router.get("/health", summary="Policy PDP health")
async def policy_health():
    c = get_onap_client()
    resp = await c.policy_get("/policy/pap/v1/healthcheck")
    return {"status": "ok" if resp.status_code < 400 else "error",
            "http_status": resp.status_code}


# ── List policies ─────────────────────────────────────────────────────────────
@router.get("/list", summary="List deployed policies")
async def list_policies():
    c = get_onap_client()
    resp = await c.policy_get("/policy/api/v1/policytypes")
    if resp.status_code == 404:
        return {"policy_types": []}
    _raise(resp, "list_policies")
    return resp.json()


# ── Create closed-loop policy ─────────────────────────────────────────────────
class ClosedLoopPolicy(BaseModel):
    policy_name:    str = "DDoS-Mitigation-Policy"
    policy_version: str = "1.0.0"
    # Trigger condition
    event_type:     str = "dcae.dmaap.alert"
    attack_type:    str = "UDP_Flood"          # UDP_Flood | SYN_Flood | HTTP_Flood
    confidence_threshold: float = 0.85
    # Action
    action_type:    str = "MultiCloud-CNF-Deploy"  # MultiCloud-CNF-Deploy | Scale-Out | Terminate
    cnf_template:   str = "cnf-scrubber"       # which CNF to deploy
    cloud_region:   str = "k3s-builder-232"
    tier:           str = "T3"                 # T0 | T1 | T2 | T3


@router.post("/closed-loop", summary="Create DDoS closed-loop policy")
async def create_closed_loop_policy(body: ClosedLoopPolicy):
    """
    Creates a TOSCA-based policy for ONAP Policy Framework.
    Triggers SO CNF deploy when AI detects DDoS above confidence threshold.
    """
    c = get_onap_client()

    policy_payload = {
        "tosca_definitions_version": "tosca_simple_yaml_1_1_0",
        "topology_template": {
            "policies": [{
                body.policy_name: {
                    "type": "onap.policies.controlloop.Operational",
                    "type_version": "1.0.0",
                    "version": body.policy_version,
                    "metadata": {
                        "policy-id":      body.policy_name,
                        "policy-version": body.policy_version,
                    },
                    "properties": {
                        "id":      body.policy_name,
                        "timeout": 1200,
                        "abatement": False,
                        "operations": [{
                            "id": f"deploy-{body.cnf_template}",
                            "description": f"Deploy {body.cnf_template} on {body.attack_type} detection",
                            "operation": {
                                "actor":     "SO",
                                "operation": "VF Module Create",
                                "target": {
                                    "targetType": "VNF",
                                },
                            },
                            "timeout": 300,
                            "retries": 1,
                            "success": "final_success",
                            "failure": "final_failure",
                        }],
                        "controllerName": "drools",
                        "trigger": {
                            "event_type":       body.event_type,
                            "attack_type":      body.attack_type,
                            "confidence_min":   body.confidence_threshold,
                            "tier":             body.tier,
                        },
                    }
                }
            }]
        }
    }

    resp = await c.policy_post(
        f"/policy/api/v1/policytypes/onap.policies.controlloop.Operational"
        f"/versions/1.0.0/policies",
        json=policy_payload
    )
    _raise(resp, "create_closed_loop_policy")
    return {
        "created": True,
        "policy_name":    body.policy_name,
        "attack_type":    body.attack_type,
        "action":         body.action_type,
        "cnf_template":   body.cnf_template,
        "cloud_region":   body.cloud_region,
    }


@router.post("/deploy/{policy_name}", summary="Deploy policy to PDP group")
async def deploy_policy(policy_name: str, version: str = "1.0.0"):
    c = get_onap_client()
    resp = await c.policy_post("/policy/pap/v1/pdps/policies", json={
        "policies": [{"policy-id": policy_name, "policy-version": version}]
    })
    _raise(resp, "deploy_policy")
    return {"deployed": policy_name, "version": version}


# ── Pre-built policy templates ────────────────────────────────────────────────
POLICY_TEMPLATES = [
    {
        "id":          "ddos-udp-t3",
        "name":        "UDP Flood → Deploy Scrubber (T3)",
        "description": "Khi AI detect UDP Flood confidence ≥ 0.85 → MultiCloud deploy cnf-scrubber",
        "defaults": {
            "event_type": "dcae.ves.fault", "attack_type": "UDP_Flood",
            "confidence_threshold": 0.85, "action_type": "MultiCloud-CNF-Deploy",
            "cnf_template": "cnf-scrubber", "tier": "T3"
        }
    },
    {
        "id":          "ddos-syn-t2",
        "name":        "SYN Ramp → Deploy RateLimiter (T2 Proactive)",
        "description": "Khi Transformer forecast P(t+30s) ≥ 0.5 → MultiCloud deploy cnf-ratelimiter",
        "defaults": {
            "event_type": "dcae.ves.forecast", "attack_type": "SYN_Flood",
            "confidence_threshold": 0.50, "action_type": "MultiCloud-CNF-Deploy",
            "cnf_template": "cnf-ratelimiter", "tier": "T2"
        }
    },
    {
        "id":          "ddos-blackhole-t4",
        "name":        "Sustained Attack → Blackhole (T4)",
        "description": "Khi attack kéo dài + confidence cao → MultiCloud deploy cnf-blackhole drop tất cả",
        "defaults": {
            "event_type": "dcae.ves.fault", "attack_type": "Sustained_DDoS",
            "confidence_threshold": 0.95, "action_type": "MultiCloud-CNF-Deploy",
            "cnf_template": "cnf-blackhole", "tier": "T4"
        }
    },
]


@router.get("/templates", summary="List pre-built closed-loop policy templates")
async def list_policy_templates():
    return POLICY_TEMPLATES
