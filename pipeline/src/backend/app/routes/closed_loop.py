"""
Closed-loop routes — Timeline, dispatcher status, CNF instance list.
"""
from __future__ import annotations

import os
import subprocess
import json
from typing import Any
from fastapi import APIRouter, Query, HTTPException

from app.lib.dispatcher import Dispatcher  # noqa
from app.lib.policy_subscriber import PolicySubscriber  # noqa

router = APIRouter(prefix="/closed-loop", tags=["closed-loop"])


@router.get("/dispatcher/info", summary="Dispatcher status")
def dispatcher_info() -> dict[str, Any]:
    return Dispatcher.get().info()


@router.get("/policy/info", summary="PolicySubscriber status (Kafka policy.cl.management)")
def policy_info() -> dict[str, Any]:
    return PolicySubscriber.get().info()


@router.get("/policy/recent", summary="Recent policy decisions từ Kafka policy.cl.management")
def policy_recent(n: int = Query(20, ge=1, le=256)) -> dict[str, Any]:
    items = PolicySubscriber.get().recent(n=n)
    return {"count": len(items), "decisions": items}


@router.get("/timeline", summary="Closed-loop timeline (AI event → dispatch → helm install)")
def timeline(n: int = Query(50, ge=1, le=256)) -> dict[str, Any]:
    items = Dispatcher.get().timeline(n=n)
    return {"count": len(items), "events": items}


def _ctx_args() -> list[str]:
    ctx = os.environ.get("KUBE_CONTEXT", "")
    return ["--kube-context", ctx] if ctx else []


def _kubectl_ctx_args() -> list[str]:
    ctx = os.environ.get("KUBE_CONTEXT", "")
    return ["--context", ctx] if ctx else []


@router.get("/cnf/instances", summary="Active CNF instances trong ns onap-cnf (k3s-builder)")
def cnf_instances() -> dict[str, Any]:
    try:
        releases = subprocess.run(
            ["helm"] + _ctx_args() + ["list", "-n", "onap-cnf", "-l", "pad-onap/cnf!=", "-o", "json"],
            capture_output=True, text=True, timeout=10
        )
        rel = json.loads(releases.stdout) if releases.returncode == 0 else []
        # Cross-namespace (MultiCloud có thể deploy vào default thay onap-cnf)
        pods = subprocess.run(
            ["kubectl"] + _kubectl_ctx_args() + ["get", "pods", "-A",
             "-l", "pad-onap/cnf", "-o", "json"],
            capture_output=True, text=True, timeout=10
        )
        pod_list = []
        if pods.returncode == 0:
            data = json.loads(pods.stdout)
            for p in data.get("items", []):
                # Bỏ pod Terminating (deletionTimestamp != null)
                if p["metadata"].get("deletionTimestamp"):
                    continue
                pod_list.append({
                    "name":  p["metadata"]["name"],
                    "namespace": p["metadata"].get("namespace"),
                    "phase": p["status"].get("phase"),
                    "ready": all(c.get("ready") for c in (p["status"].get("containerStatuses") or [])),
                    "node":  p["spec"].get("nodeName"),
                    "labels": p["metadata"].get("labels", {}),
                    "started_at": p["status"].get("startTime"),
                })
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {e}")
    return {"releases": rel, "pods": pod_list}


@router.delete("/cnf/{release}", summary="Cleanup CNF — DELETE MultiCloud /v1/instance (canonical) + pause 300s")
def cnf_uninstall(release: str, pause_s: int = 300) -> dict[str, Any]:
    if release not in ("cnf-scrubber", "cnf-blackhole"):
        raise HTTPException(status_code=400, detail="only cnf-scrubber|cnf-blackhole")
    import httpx
    mc_url = os.environ.get("MULTICLOUD_K8S_URL", "http://10.10.6.231:30498")
    suffix = release.replace("cnf-", "")
    deleted = []
    # 1. Find + DELETE all MultiCloud instances matching rb-name=release (canonical)
    try:
        r = httpx.get(f"{mc_url}/v1/instance", timeout=10)
        if r.status_code == 200:
            for inst in r.json() or []:
                if inst.get("request", {}).get("rb-name") == release:
                    inst_id = inst.get("id")
                    d = httpx.delete(f"{mc_url}/v1/instance/{inst_id}", timeout=10)
                    deleted.append({"id": inst_id, "http": d.status_code})
    except Exception as e:
        return {"ok": False, "error": f"MultiCloud DELETE fail: {e}", "paused_s": pause_s}

    # 2. Fallback: also kubectl delete by label (catch any leftover pods)
    subprocess.run(
        ["kubectl"] + _kubectl_ctx_args() + [
            "delete", "deployment,service,replicaset,pod,job", "-A",
            "-l", f"pad-onap/cnf={suffix}", "--ignore-not-found",
        ],
        capture_output=True, text=True, timeout=15,
    )
    # Also delete any leftover with k8splugin label (MultiCloud rendered)
    subprocess.run(
        ["kubectl"] + _kubectl_ctx_args() + [
            "delete", "deployment,service,replicaset,pod", "-A",
            "-l", f"app={release}", "--ignore-not-found",
        ],
        capture_output=True, text=True, timeout=15,
    )
    Dispatcher.get().pause_cnf(release, seconds=pause_s)
    return {"ok": True, "instances_deleted": deleted, "paused_s": pause_s}


@router.post("/cnf/{release}/resume", summary="Cho phép dispatcher install CNF lại (clear pause)")
def cnf_resume(release: str) -> dict[str, Any]:
    if release not in ("cnf-scrubber", "cnf-blackhole"):
        raise HTTPException(status_code=400, detail="only cnf-scrubber|cnf-blackhole")
    Dispatcher.get().resume_cnf(release)
    return {"ok": True, "cnf_profile": release, "msg": "pause cleared"}
