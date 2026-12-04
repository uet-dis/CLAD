"""CLAD controller API: experiment configuration, service-monitor feedback, CNF setup/teardown."""
from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.lib.controller import Controller, PROFILES

router = APIRouter(prefix="/controller", tags=["controller"])


class ConfigReq(BaseModel):
    run_id: str
    profile: str
    target_ip: str
    overrides: Optional[dict] = None


@router.post("/config")
def config(req: ConfigReq) -> dict[str, Any]:
    if req.profile not in PROFILES:
        raise HTTPException(400, f"profile must be one of {list(PROFILES)}")
    try:
        return Controller.get().configure(req.run_id, req.profile, req.target_ip, req.overrides)
    except (RuntimeError, ValueError) as e:
        raise HTTPException(409, str(e))


@router.post("/start")
def start() -> dict[str, Any]:
    Controller.get().start()
    return {"ok": True}


@router.post("/stop")
def stop() -> dict[str, Any]:
    Controller.get().stop()
    return {"ok": True}


@router.get("/state")
def state() -> dict[str, Any]:
    return Controller.get().info()


@router.post("/service")
def service(summary: dict) -> dict[str, Any]:
    Controller.get().push_service(summary)
    return {"ok": True}


@router.post("/warm-standby")
async def warm_standby(target_ip: str) -> dict[str, Any]:
    return await run_in_threadpool(Controller.get().prepare_warm_standby, target_ip)


@router.post("/teardown")
async def teardown() -> dict[str, Any]:
    return await run_in_threadpool(Controller.get().teardown)
