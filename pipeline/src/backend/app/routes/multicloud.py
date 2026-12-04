"""
MultiCloud K8s Plugin routes
Registers clusters, Helm chart definitions, and profiles so SO can deploy CNFs.

ONAP MultiCloud K8s Plugin API:
  POST /v1/connectivity-info          → register cluster (kubeconfig)
  GET  /v1/connectivity-info          → list clusters
  DELETE /v1/connectivity-info/{name} → remove cluster

  POST /v1/rb/definition              → register Helm chart blueprint
  POST /v1/rb/definition/{n}/{v}/content → upload .tgz chart
  GET  /v1/rb/definition              → list definitions

  POST /v1/rb/definition/{n}/{v}/profile → create deploy profile
  GET  /v1/rb/definition/{n}/{v}/profile → list profiles

  POST /v1/instance                   → instantiate (SO calls this via proxy)
  GET  /v1/instance                   → list instances
  DELETE /v1/instance/{id}            → terminate
"""
from __future__ import annotations
import io
import os
import tarfile
from pathlib import Path

import structlog
import yaml
from fastapi import APIRouter, HTTPException, UploadFile, File
from pydantic import BaseModel
from app.config import get_settings
from app.lib.onap_client import get_onap_client

log = structlog.get_logger()
router = APIRouter(prefix="/multicloud", tags=["multicloud"])

CHARTS_DIR  = Path(os.environ.get("HELM_CHART_DIR", "/app/helm"))  # deploy/helm/<rb_name>/
KUBECONFIGS = Path(get_settings().data_dir) / "kubeconfigs"

MC_BASE = "/v1"


def _raise(resp, action: str):
    if not (200 <= resp.status_code < 300):
        try:    detail = resp.json()
        except: detail = resp.text[:400]
        raise HTTPException(status_code=resp.status_code,
                            detail={"action": action, "multicloud": detail})


def _mc_headers() -> dict:
    return {"Content-Type": "application/json", "Accept": "application/json"}


def _mc_url(path: str) -> str:
    s = get_settings()
    return f"http://{s.onap_node_ip}:{s.multicloud_k8s_port}{path}"


# ─── Connectivity Info (cluster registration) ─────────────────────────────────

class ConnectivityInfo(BaseModel):
    cloud_region:  str = "k3s-builder-232"
    cloud_owner:   str = "onap-k8s"
    other_connectivity_list: dict = {}


@router.post("/connectivity", summary="Register K8s cluster in MultiCloud")
async def register_cluster(body: ConnectivityInfo):
    """
    Uploads kubeconfig from local storage into MultiCloud K8s Plugin.
    Prerequisite: kubeconfig must be uploaded via Cloud Regions panel first.
    """
    kube_path = KUBECONFIGS / f"{body.cloud_region}.yaml"
    if not kube_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"No kubeconfig for '{body.cloud_region}'. "
                   "Upload via Cloud Regions panel first."
        )

    with open(kube_path) as f:
        kubeconfig_content = f.read()

    # Ensure server addr is reachable (replace 127.0.0.1 with actual IP)
    kube_data = yaml.safe_load(kubeconfig_content)
    for cluster in kube_data.get("clusters", []):
        server = cluster.get("cluster", {}).get("server", "")
        if "127.0.0.1" in server:
            log.warning("kubeconfig_local_addr", server=server,
                        note="Replace 127.0.0.1 with actual cluster IP for MultiCloud")

    c = get_onap_client()
    import json
    metadata = json.dumps({
        "cloud-region": body.cloud_region,
        "cloud-owner":  body.cloud_owner,
    })
    files = {
        "metadata": (None, metadata, "application/json"),
        "file": ("kubeconfig", kubeconfig_content, "application/octet-stream"),
    }
    # Note: no json/content param, just files. httpx will set multipart/form-data.
    resp = await c.request("POST", c.mc_url("/v1/connectivity-info"), headers={"Accept":"application/json"}, files=files)
    _raise(resp, "register_cluster")
    return {"registered": body.cloud_region, "cloud_owner": body.cloud_owner}


@router.get("/connectivity", summary="List registered clusters")
async def list_clusters():
    c = get_onap_client()
    resp = await c.mc_get(f"{MC_BASE}/connectivity-info")
    if resp.status_code == 404:
        return []
    _raise(resp, "list_clusters")
    return resp.json()


@router.delete("/connectivity/{cloud_region}", summary="Remove cluster registration")
async def remove_cluster(cloud_region: str):
    c = get_onap_client()
    resp = await c.mc_delete(f"{MC_BASE}/connectivity-info/{cloud_region}")
    _raise(resp, "remove_cluster")
    return {"removed": cloud_region}


# ─── RB Definition (Helm chart blueprint) ────────────────────────────────────

class RbDefinition(BaseModel):
    rb_name:     str = "cnf-ratelimiter"
    rb_version:  str = "1.0.0"
    chart_name:  str = ""          # if empty, uses rb_name
    description: str = "CNF from CLAD"
    labels:      dict = {"app": "onap-cnf"}


@router.post("/rb/definition", summary="Register Helm chart definition")
async def create_rb_definition(body: RbDefinition):
    c = get_onap_client()
    payload = {
        "rb-name":     body.rb_name,
        "rb-version":  body.rb_version,
        "chart-name":  body.chart_name or body.rb_name,
        "description": body.description,
        "labels":      body.labels,
    }
    resp = await c.mc_post(f"{MC_BASE}/rb/definition", json=payload)
    _raise(resp, "create_rb_definition")
    return resp.json()


@router.get("/rb/definition", summary="List Helm chart definitions")
async def list_rb_definitions():
    c = get_onap_client()
    resp = await c.mc_get(f"{MC_BASE}/rb/definition")
    if resp.status_code == 404:
        return []
    _raise(resp, "list_rb_definitions")
    return resp.json()


@router.post("/rb/definition/{rb_name}/{rb_version}/content",
             summary="Upload Helm chart .tgz to a definition")
async def upload_rb_content(rb_name: str, rb_version: str, file: UploadFile = File(...)):
    c = get_onap_client()
    content = await file.read()
    resp = await c.mc_post_binary(
        f"{MC_BASE}/rb/definition/{rb_name}/{rb_version}/content",
        content=content,
        content_type="application/octet-stream",
    )
    _raise(resp, "upload_rb_content")
    return {"uploaded": file.filename, "rb_name": rb_name, "rb_version": rb_version}


@router.post("/rb/definition/{rb_name}/{rb_version}/content/from-template",
             summary="Auto-package CNF template chart and upload")
async def upload_from_template(rb_name: str, rb_version: str):
    """
    Packages the local Helm chart from deploy/helm/{rb_name}/
    into a .tgz and uploads to MultiCloud K8s Plugin automatically.
    """
    chart_dir = CHARTS_DIR / rb_name
    if not chart_dir.exists():
        raise HTTPException(status_code=404,
                            detail=f"Template '{rb_name}' not found in deploy/helm/")

    # Create .tgz in memory
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(chart_dir, arcname=rb_name)
    tgz_bytes = buf.getvalue()

    c = get_onap_client()
    resp = await c.mc_post_binary(
        f"{MC_BASE}/rb/definition/{rb_name}/{rb_version}/content",
        content=tgz_bytes,
        content_type="application/octet-stream",
    )
    _raise(resp, "upload_from_template")
    return {"packaged": rb_name, "size_bytes": len(tgz_bytes),
            "rb_name": rb_name, "rb_version": rb_version}


# ─── RB Profile ───────────────────────────────────────────────────────────────

class RbProfile(BaseModel):
    profile_name:  str = "default"
    release_name:  str = ""        # if empty, uses rb_name
    namespace:     str = "onap-cnf"
    ku_version:    str = "1.28"
    labels:        dict = {}
    override_values: dict = {}


@router.post("/rb/definition/{rb_name}/{rb_version}/profile",
             summary="Create deploy profile for a definition")
async def create_rb_profile(rb_name: str, rb_version: str, body: RbProfile):
    c = get_onap_client()
    payload = {
        "profile-name":   body.profile_name,
        "release-name":   body.release_name or rb_name,
        "namespace":      body.namespace,
        "kubernetes-version": body.ku_version,
        "labels":         body.labels,
        "override-values": body.override_values,
        "rb-name":         rb_name,
        "rb-version":      rb_version,
    }
    resp = await c.mc_post(
        f"{MC_BASE}/rb/definition/{rb_name}/{rb_version}/profile",
        json=payload,
    )
    _raise(resp, "create_rb_profile")
    return resp.json()


@router.get("/rb/definition/{rb_name}/{rb_version}/profile",
            summary="List profiles for a definition")
async def list_rb_profiles(rb_name: str, rb_version: str):
    c = get_onap_client()
    resp = await c.mc_get(f"{MC_BASE}/rb/definition/{rb_name}/{rb_version}/profile")
    if resp.status_code == 404:
        return []
    _raise(resp, "list_rb_profiles")
    return resp.json()


# ─── One-shot: Full registration of a CNF template ───────────────────────────

class FullRegisterBody(BaseModel):
    template_id:   str = "cnf-ratelimiter"
    rb_version:    str = "1.0.0"
    profile_name:  str = "default"
    namespace:     str = "onap-cnf"
    cloud_region:  str = "k3s-builder-232"
    cloud_owner:   str = "onap-k8s"
    override_values: dict = {}


@router.post("/register-cnf", summary="🚀 One-shot: register CNF template in MultiCloud K8s Plugin")
async def register_cnf_template(body: FullRegisterBody):
    """
    Full registration pipeline:
    1. Register cluster connectivity (kubeconfig)
    2. Create RB definition
    3. Package + upload Helm chart .tgz
    4. Create default profile
    """
    steps = []
    c = get_onap_client()

    # Step 1 — Connectivity
    try:
        kube_path = KUBECONFIGS / f"{body.cloud_region}.yaml"
        if not kube_path.exists():
            raise ValueError(f"No kubeconfig for {body.cloud_region}")
        
        # Check if already exists
        chk = await c.mc_get(f"{MC_BASE}/connectivity-info/{body.cloud_region}")
        if chk.status_code == 200:
            steps.append({"step": "connectivity", "status": "ok", "note": "already exists"})
        else:
            with open(kube_path) as f:
                kube_content = f.read()
            import json
            metadata = json.dumps({
                "cloud-region": body.cloud_region,
                "cloud-owner":  body.cloud_owner,
            })
            files = {
                "metadata": (None, metadata, "application/json"),
                "file": ("kubeconfig", kube_content, "application/octet-stream"),
            }
            resp = await c.request("POST", c.mc_url("/v1/connectivity-info"), headers={"Accept":"application/json"}, files=files)
            steps.append({"step": "connectivity", "status": "ok" if resp.status_code < 300 else "warn",
                          "http": resp.status_code})
    except Exception as e:
        steps.append({"step": "connectivity", "status": "error", "error": str(e)})

    # Step 2 — RB Definition
    try:
        chk = await c.mc_get(f"{MC_BASE}/rb/definition/{body.template_id}/{body.rb_version}")
        if chk.status_code == 200:
            steps.append({"step": "rb_definition", "status": "ok", "note": "already exists"})
        else:
            resp = await c.mc_post(f"{MC_BASE}/rb/definition", json={
                "rb-name": body.template_id, "rb-version": body.rb_version,
                "chart-name": body.template_id, "description": f"CLAD: {body.template_id}",
                "labels": {"onap-tools": "true"},
            })
            steps.append({"step": "rb_definition", "status": "ok" if resp.status_code < 300 else "warn",
                          "http": resp.status_code})
    except Exception as e:
        steps.append({"step": "rb_definition", "status": "error", "error": str(e)})

    # Step 3 — Package + Upload chart
    try:
        chart_dir = CHARTS_DIR / body.template_id
        if not chart_dir.exists():
            raise ValueError(f"Chart dir not found: {chart_dir}")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            tar.add(chart_dir, arcname=body.template_id)
        tgz = buf.getvalue()
        resp = await c.mc_post_binary(
            f"{MC_BASE}/rb/definition/{body.template_id}/{body.rb_version}/content",
            content=tgz, content_type="application/octet-stream",
        )
        steps.append({"step": "upload_chart", "status": "ok" if resp.status_code < 300 else "warn",
                      "http": resp.status_code, "size_bytes": len(tgz)})
    except Exception as e:
        steps.append({"step": "upload_chart", "status": "error", "error": str(e)})

    # Step 4 — Profile
    try:
        chk = await c.mc_get(f"{MC_BASE}/rb/definition/{body.template_id}/{body.rb_version}/profile/{body.profile_name}")
        if chk.status_code == 200:
            steps.append({"step": "rb_profile", "status": "ok", "note": "already exists"})
        else:
            resp = await c.mc_post(
                f"{MC_BASE}/rb/definition/{body.template_id}/{body.rb_version}/profile",
                json={"profile-name": body.profile_name,
                      "release-name": body.template_id,
                      "namespace":    body.namespace,
                      "kubernetes-version": "1.28",
                      "rb-name":      body.template_id,
                      "rb-version":   body.rb_version,
                      "override-values": body.override_values},
            )
            steps.append({"step": "rb_profile", "status": "ok" if resp.status_code < 300 else "warn",
                          "http": resp.status_code})
    except Exception as e:
        steps.append({"step": "rb_profile", "status": "error", "error": str(e)})

    overall = "complete" if all(s["status"] in ("ok", "warn") for s in steps) else "partial"
    return {"status": overall, "template_id": body.template_id,
            "cloud_region": body.cloud_region, "steps": steps}


# ─── Instances ────────────────────────────────────────────────────────────────

@router.get("/instances", summary="List all CNF instances via MultiCloud")
async def list_instances():
    c = get_onap_client()
    resp = await c.mc_get(f"{MC_BASE}/instance")
    if resp.status_code == 404:
        return []
    _raise(resp, "list_instances")
    return resp.json()


@router.delete("/instances/{instance_id}", summary="Terminate CNF instance")
async def terminate_instance(instance_id: str):
    c = get_onap_client()
    resp = await c.mc_delete(f"{MC_BASE}/instance/{instance_id}")
    _raise(resp, "terminate_instance")
    return {"terminated": instance_id}
