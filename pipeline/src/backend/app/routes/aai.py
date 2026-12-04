"""Phase 4: A&AI Infrastructure Registration"""
from __future__ import annotations
import structlog
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from app.lib.onap_client import get_onap_client

log = structlog.get_logger()
router = APIRouter(prefix="/aai", tags=["aai"])


def _raise(resp, action: str):
    if resp.status_code >= 300 and resp.status_code not in (200, 201, 204):
        try:
            detail = resp.json()
        except Exception:
            detail = resp.text[:200]
        raise HTTPException(status_code=resp.status_code, detail={"action": action, "onap": detail})


# ── 4.0 List existing cloud regions ──────────────────────────────────────────
@router.get("/cloud-regions", summary="4.0 List registered cloud regions")
async def list_cloud_regions():
    c = get_onap_client()
    resp = await c.aai_get("/aai/v30/cloud-infrastructure/cloud-regions")
    if resp.status_code == 404:
        return {"cloud_regions": []}
    _raise(resp, "list_cloud_regions")
    data = resp.json()
    return {"cloud_regions": data.get("cloud-region", [])}


# ── 4.1 Register Cloud Region ─────────────────────────────────────────────────
class CloudRegionBody(BaseModel):
    cloud_owner: str = "onap"
    cloud_region_id: str = "RegionOne"
    cloud_type: str = "openstack"
    cloud_version: str = "train"
    cloud_zone: str = "nova"
    complex_name: str = "onap-complex"


@router.put("/cloud-region", summary="4.1 Register Cloud Region in A&AI")
async def register_cloud_region(body: CloudRegionBody):
    c = get_onap_client()
    path = f"/aai/v30/cloud-infrastructure/cloud-regions/cloud-region/{body.cloud_owner}/{body.cloud_region_id}"
    resp = await c.aai_put(path, json={
        "cloud-owner":          body.cloud_owner,
        "cloud-region-id":      body.cloud_region_id,
        "cloud-type":           body.cloud_type,
        "cloud-region-version": body.cloud_version,
        "complex-name":         body.complex_name,
        "cloud-zone":           body.cloud_zone,
        "status":               "active",
        "orchestration-disabled": False,
        "in-maint":             False,
    })
    _raise(resp, "register_cloud_region")
    return {"status": "registered", "cloud_owner": body.cloud_owner, "cloud_region_id": body.cloud_region_id}


# ── 4.2 Register Tenant ───────────────────────────────────────────────────────
class TenantBody(BaseModel):
    cloud_owner: str = "onap"
    cloud_region_id: str = "RegionOne"
    tenant_id: str = "onap-tenant-001"
    tenant_name: str = "onap"


@router.put("/tenant", summary="4.2 Register Tenant under Cloud Region")
async def register_tenant(body: TenantBody):
    c = get_onap_client()
    path = (f"/aai/v30/cloud-infrastructure/cloud-regions/cloud-region/"
            f"{body.cloud_owner}/{body.cloud_region_id}/tenants/tenant/{body.tenant_id}")
    resp = await c.aai_put(path, json={
        "tenant-id":   body.tenant_id,
        "tenant-name": body.tenant_name,
    })
    _raise(resp, "register_tenant")
    return {"status": "registered", "tenant_id": body.tenant_id}


# ── 4.3 Create Customer + Service Subscription ────────────────────────────────
class CustomerBody(BaseModel):
    customer_id: str = "Demonstration"
    customer_name: str = "Demonstration"
    service_type: str  # = SDC service name


@router.put("/customer", summary="4.3 Create Customer + Service Subscription")
async def create_customer(body: CustomerBody):
    c = get_onap_client()
    # Create customer
    r1 = await c.aai_put(
        f"/aai/v30/business/customers/customer/{body.customer_id}",
        json={"global-customer-id": body.customer_id,
              "subscriber-name":    body.customer_name,
              "subscriber-type":    "INFRA"},
    )
    # Service subscription
    r2 = await c.aai_put(
        f"/aai/v30/business/customers/customer/{body.customer_id}"
        f"/service-subscriptions/service-subscription/{body.service_type}",
        json={"service-type": body.service_type},
    )
    for resp, action in [(r1, "create_customer"), (r2, "create_subscription")]:
        _raise(resp, action)
    return {
        "status":       "created",
        "customer_id":  body.customer_id,
        "service_type": body.service_type,
    }
