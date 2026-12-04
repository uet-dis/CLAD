"""
CLAD closed-loop controller (Algorithm 1: guarded evidence-to-intent decision with
hysteresis and dwell time).

One decision per detection window (DCAE Analytics event on ai.detections, 5 s):

  p_t  attack evidence     = max_{c != BENIGN} P(c)            (multi-class detector output)
  r_t  traffic severity    = clip((pkts - base) / (ref - base))  (victim window packet count)
  v_t  SLO-violation signal = fraction of legitimate requests in the latest service window
                              that failed or exceeded the latency SLO (service monitor push)
  q_t  = alpha*p + beta*r + (1-alpha-beta)*v                       (Eq. 6)

Action set A = {withdraw(meter), drop (filter UDP sport 389 toward the service),
blackhole (drop all UDP toward the service)}, ordered by strength. Candidate selection is a
predefined priority rule (weakest action compatible with the intent that passes the hard
guards), not an argmin over estimated costs.

Transitions are committed only after enforcement acknowledgment from the CNF (rule present
in the edge node's FORWARD path). Dwell and cooldown are measured from the last confirmed
(acknowledged) change. Every window and every transition step is appended to
<DATA_DIR>/experiments/<run_id>/controller.jsonl.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Optional

import httpx

from app.lib.ai_subscriber import AISubscriber

log = logging.getLogger("controller")

KUBE_CONTEXT    = os.environ.get("KUBE_CONTEXT", "k3s-builder")
MC_URL          = os.environ.get("MULTICLOUD_K8S_URL", "http://10.10.6.231:30498")
MC_REGION       = os.environ.get("MC_CLOUD_REGION", "k3s-builder-232")
DATA_DIR        = Path(os.environ.get("DATA_DIR", "/app/data"))
CNF_RB          = ("cnf-scrubber", "2.0.0")
CNF_SELECTOR    = "app=clad-scrubber"
STRENGTH        = {"none": 0, "meter": 0, "drop": 1, "blackhole": 2}


@dataclass
class Params:
    profile: str = "C4"
    enabled: bool = True            # C1: False (observe and log only)
    adaptive: bool = True           # C2: False (initial activation only, no later revisions)
    deploy_mode: str = "on-demand"  # on-demand | warm-standby
    alpha: float = 0.5
    beta: float = 0.25
    gamma_on: float = 0.5
    gamma_off: float = 0.3
    k_on: int = 2
    k_off: int = 3
    k_esc: int = 3
    dwell_s: float = 30.0
    cooldown_s: float = 15.0
    base_pkts: float = 1000.0       # benign window packet count (service traffic only)
    ref_pkts: float = 6000.0        # packet count treated as full severity
    release_pps: float = 50.0       # ingress attack rate (CNF meter) below which release is allowed
    slo_viol_esc: float = 0.2       # SLO-violation fraction treated as "violation persists"
    conf_guard_blackhole: float = 0.6   # hard guard: blackhole needs p >= this
    collateral_avail_min: float = 0.5   # hard guard: availability floor under active mitigation
    ack_timeout_s: float = 120.0
    service_max_age_s: float = 8.0


PROFILES = {
    "C1": dict(enabled=False),
    "C2": dict(adaptive=False),
    "C3": dict(gamma_on=0.5, gamma_off=0.5, k_on=1, k_off=1, k_esc=1, dwell_s=0.0, cooldown_s=0.0),
    "C4": dict(),
    "C5": dict(deploy_mode="warm-standby"),
}


@dataclass
class State:
    run_id: str = ""
    target_ip: str = ""
    active: bool = False
    action: str = "none"            # confirmed action in effect: none | meter | drop | blackhole
    rev: int = 0
    last_change_ts: float = 0.0     # time of last acknowledged change
    n_on: int = 0
    n_off: int = 0
    n_esc: int = 0
    n_coll: int = 0
    activated_once: bool = False
    cnf_pod: Optional[str] = None
    cnf_ns: Optional[str] = None
    mc_instance: Optional[str] = None
    meter_last: Optional[tuple] = None   # (epoch, matched_pkts)
    meter_pps: Optional[float] = None
    last_event_id: Optional[str] = None
    service: dict = field(default_factory=dict)


def _kubectl(*args, timeout=20, input=None) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", "--context", KUBE_CONTEXT, *args],
                          capture_output=True, text=True, timeout=timeout, input=input)


class Controller:
    _instance: Optional["Controller"] = None
    _cls_lock = threading.Lock()

    @classmethod
    def get(cls) -> "Controller":
        with cls._cls_lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def __init__(self):
        self.p = Params()
        self.s = State()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._log_path: Optional[Path] = None

    # ── public API ───────────────────────────────────────────────────────────
    def configure(self, run_id: str, profile: str, target_ip: str, overrides: dict | None = None) -> dict:
        with self._lock:
            if self.s.active:
                raise RuntimeError("controller is running; stop it first")
            p = Params(profile=profile, **PROFILES[profile])
            for k, v in (overrides or {}).items():
                if not hasattr(p, k):
                    raise ValueError(f"unknown parameter {k}")
                setattr(p, k, type(getattr(p, k))(v))
            self.p = p
            self.s = State(run_id=run_id, target_ip=target_ip)
            d = DATA_DIR / "experiments" / run_id
            d.mkdir(parents=True, exist_ok=True)
            self._log_path = d / "controller.jsonl"
            self._emit("config", params=asdict(p), target_ip=target_ip)
            return asdict(p)

    def start(self):
        with self._lock:
            self._adopt_existing_cnf()
            self.s.active = True
            # Ignore detections produced before the run started.
            recent = AISubscriber.get().recent(1)
            self.s.last_event_id = recent[-1].get("event_id") if recent else None
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="clad-controller", daemon=True)
            self._thread.start()
            self._emit("start")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        with self._lock:
            self.s.active = False
            self._emit("stop", action=self.s.action, rev=self.s.rev)

    def push_service(self, summary: dict):
        with self._lock:
            summary = dict(summary, received=time.time())
            self.s.service = summary
            if self.s.active:
                self._emit("service", **summary)

    def info(self) -> dict:
        with self._lock:
            return {"params": asdict(self.p), "state": {k: v for k, v in asdict(self.s).items()}}

    def prepare_warm_standby(self, target_ip: str) -> dict:
        """Instantiate the scrubber CNF in meter mode and wait until it is ready (C5 setup)."""
        with self._lock:
            self.s.target_ip = target_ip
            t0 = time.time()
            ok = self._instantiate(rev=0, mode_label="warm-standby")
            ready = ok and self._wait_ready(self.p.ack_timeout_s)
            return {"ready": bool(ready), "pod": self.s.cnf_pod, "instance": self.s.mc_instance,
                    "seconds": round(time.time() - t0, 3)}

    def teardown(self) -> dict:
        """Terminate every scrubber instance created through MultiCloud and wait until gone."""
        deleted = []
        try:
            for inst in httpx.get(f"{MC_URL}/v1/instance", timeout=10).json() or []:
                req = inst.get("request", {})
                if req.get("rb-name") == CNF_RB[0] and req.get("rb-version") == CNF_RB[1]:
                    httpx.delete(f"{MC_URL}/v1/instance/{inst['id']}", timeout=30)
                    deleted.append(inst["id"])
        except Exception as e:
            log.warning("teardown error: %s", e)
        deadline = time.time() + 90
        while time.time() < deadline and self._find_cnf_pod(any_phase=True):
            time.sleep(1)
        with self._lock:
            self.s.cnf_pod = self.s.cnf_ns = self.s.mc_instance = None
            self.s.action = "none"
        return {"deleted": deleted, "remaining_pod": self._find_cnf_pod(any_phase=True)}

    # ── loop ─────────────────────────────────────────────────────────────────
    def _run(self):
        while not self._stop.is_set():
            try:
                ev = self._next_detection()
                if ev is not None:
                    self._decide(ev)
            except Exception as e:
                log.warning("controller tick error: %s", e, exc_info=True)
                self._emit("error", error=str(e))
            self._stop.wait(0.5)

    def _next_detection(self) -> Optional[dict]:
        recent = list(reversed(AISubscriber.get().recent(20)))   # oldest -> newest
        ids = [r.get("event_id") for r in recent]
        if self.s.last_event_id in ids:
            newer = recent[ids.index(self.s.last_event_id) + 1:]
        else:
            newer = recent[-1:]
        if not newer:
            return None
        ev = newer[0]
        self.s.last_event_id = ev.get("event_id")
        return ev

    # ── Algorithm 1 ──────────────────────────────────────────────────────────
    def _decide(self, ev: dict):
        p, s = self.p, self.s
        now = time.time()
        det = ev.get("detection") or {}
        probs = ev.get("class_probs") or det.get("class_probs") or {}
        p_atk = max((v for k, v in probs.items() if k != "BENIGN"), default=0.0)
        pkts = float((ev.get("victim_meta") or {}).get("total_packets") or 0)
        r = min(1.0, max(0.0, (pkts - p.base_pkts) / (p.ref_pkts - p.base_pkts)))
        svc = s.service if s.service and now - s.service.get("received", 0) <= p.service_max_age_s else {}
        v = svc.get("slo_viol_frac")
        v = float(v) if v is not None else 0.0
        avail = (svc.get("ok", 0) / svc["offered"]) if svc.get("offered") else None
        q = p.alpha * p_atk + p.beta * r + (1 - p.alpha - p.beta) * v
        self._update_meter()

        mitigating = STRENGTH.get(s.action, 0) > 0
        # persistence counters: once per valid window, reset when the condition fails
        s.n_on  = s.n_on + 1  if (not mitigating and q >= p.gamma_on) else 0
        release_ok = s.meter_pps is not None and s.meter_pps < p.release_pps
        s.n_off = s.n_off + 1 if (mitigating and q <= p.gamma_off and release_ok) else 0
        residual = r > 0 or p_atk >= p.gamma_on
        s.n_esc = s.n_esc + 1 if (mitigating and residual and v >= p.slo_viol_esc) else 0
        collateral = mitigating and avail is not None and avail < p.collateral_avail_min and release_ok
        s.n_coll = s.n_coll + 1 if collateral else 0

        rec = dict(event_id=ev.get("event_id"), det_ts=ev.get("timestamp_utc"),
                   predicted_class=ev.get("predicted_class") or det.get("predicted_class"),
                   inference_ms=det.get("inference_ms"), t_seen=now, p=round(p_atk, 4), pkts=pkts,
                   r=round(r, 4), v=round(v, 4), avail=avail, q=round(q, 4),
                   action=s.action, rev=s.rev, meter_pps=s.meter_pps,
                   n_on=s.n_on, n_off=s.n_off, n_esc=s.n_esc)

        if not p.enabled:
            self._emit("window", intent="observe", **rec)
            return

        intent, target = "maintain", None
        if s.n_coll >= 2:                                   # hard guard: collateral damage
            intent, target = "rollback", "meter"
        elif not mitigating and s.n_on >= p.k_on:
            if p.adaptive or not s.activated_once:
                intent, target = "mitigate", "drop"
        elif p.adaptive and mitigating and s.n_esc >= p.k_esc and s.action != "blackhole":
            intent, target = "escalate", "blackhole"
        elif p.adaptive and mitigating and s.n_off >= p.k_off:
            intent, target = "relax", "meter"

        # hard guard: confidence for the strongest action
        if target == "blackhole" and p_atk < p.conf_guard_blackhole:
            intent, target = "maintain", None
            rec["guard"] = "confidence"

        if target is None:
            self._emit("window", intent=intent, **rec)
            return

        since = now - s.last_change_ts if s.last_change_ts else float("inf")
        if intent != "rollback" and since < max(p.dwell_s, p.cooldown_s):
            self._emit("window", intent=intent, blocked="dwell/cooldown",
                       since_change_s=round(since, 2), **rec)
            return

        self._emit("window", intent=intent, target=target, **rec)
        self._transition(intent, target, ev)

    # ── transition with enforcement acknowledgment ───────────────────────────
    def _transition(self, intent: str, target: str, ev: dict):
        s, p = self.s, self.p
        rev = s.rev + 1
        t_req = time.time()
        self._emit("request", intent=intent, target=target, rev=rev, event_id=ev.get("event_id"))
        if not s.cnf_pod:
            self._adopt_existing_cnf()
        if not s.cnf_pod:
            if not self._instantiate(rev=rev, mode_label=p.deploy_mode):
                self._emit("failure", intent=intent, rev=rev, reason="instantiate")
                return
            if not self._wait_ready(p.ack_timeout_s - (time.time() - t_req)):
                self._emit("failure", intent=intent, rev=rev, reason="readiness timeout")
                return
        out = _kubectl("-n", s.cnf_ns, "exec", s.cnf_pod, "--", "clad-enforce", "set", target, str(rev),
                       timeout=max(5, p.ack_timeout_s - (time.time() - t_req)))
        if out.returncode != 0 or not out.stdout.startswith("ack"):
            self._emit("failure", intent=intent, rev=rev, reason=f"set failed: {out.stderr.strip()[:200]}")
            return
        t_ack = time.time()
        prev = s.action
        s.action, s.rev, s.last_change_ts = target, rev, t_ack
        s.n_on = s.n_off = s.n_esc = s.n_coll = 0
        if STRENGTH[target] > 0:
            s.activated_once = True
        self._emit("ack", intent=intent, prev=prev, action=target, rev=rev,
                   t_request=t_req, t_ack=t_ack, cnf_ack=out.stdout.strip())

    # ── CNF helpers ──────────────────────────────────────────────────────────
    def _instantiate(self, rev: int, mode_label: str) -> bool:
        s = self.s
        body = {
            "rb-name": CNF_RB[0], "rb-version": CNF_RB[1], "profile-name": "default",
            "cloud-region": MC_REGION,
            "labels": {"clad/run": s.run_id or "none", "clad/policy-rev": str(rev)},
            "override-values": {"target_ip": s.target_ip, "clad.policy_rev": str(rev),
                                "clad.deployment_mode": mode_label},
        }
        t0 = time.time()
        try:
            r = httpx.post(f"{MC_URL}/v1/instance", json=body, timeout=60)
        except Exception as e:
            self._emit("mc_instance", ok=False, error=str(e))
            return False
        ok = r.status_code in (200, 201)
        inst = r.json().get("id") if ok else None
        s.mc_instance = inst
        self._emit("mc_instance", ok=ok, http=r.status_code, instance=inst,
                   t_post=t0, t_done=time.time(), detail=r.text[:200] if not ok else "")
        return ok

    def _find_cnf_pod(self, any_phase=False) -> Optional[tuple]:
        out = _kubectl("get", "pods", "-A", "-l", CNF_SELECTOR, "-o",
                       r'jsonpath={range .items[*]}{.metadata.namespace}|{.metadata.name}|{.metadata.deletionTimestamp}|{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}')
        for line in out.stdout.splitlines():
            ns, name, deleting, ready = (line.split("|") + ["", "", "", ""])[:4]
            if not name:
                continue
            if any_phase:
                return ns, name
            if not deleting and ready == "True":
                return ns, name
        return None

    def _adopt_existing_cnf(self):
        found = self._find_cnf_pod()
        if found:
            self.s.cnf_ns, self.s.cnf_pod = found

    def _wait_ready(self, timeout: float) -> bool:
        deadline = time.time() + max(1.0, timeout)
        while time.time() < deadline:
            found = self._find_cnf_pod()
            if found:
                self.s.cnf_ns, self.s.cnf_pod = found
                self._emit("cnf_ready", pod=found[1], ns=found[0])
                return True
            time.sleep(0.5)
        return False

    def _update_meter(self):
        s = self.s
        if not s.cnf_pod:
            s.meter_pps = None
            return
        out = _kubectl("-n", s.cnf_ns, "exec", s.cnf_pod, "--", "clad-enforce", "stats", timeout=10)
        if out.returncode != 0:
            s.meter_pps = None
            return
        parts = out.stdout.split()
        epoch, pkts = time.time(), float(parts[3])   # backend clock (CNF date has 1 s resolution)
        if s.meter_last and epoch > s.meter_last[0]:
            # counters restart when the rule is replaced on a policy change
            delta = pkts - s.meter_last[1] if pkts >= s.meter_last[1] else pkts
            s.meter_pps = delta / (epoch - s.meter_last[0])
        s.meter_last = (epoch, pkts)

    # ── logging ──────────────────────────────────────────────────────────────
    def _emit(self, kind: str, **kw):
        rec = {"ts": time.time(), "kind": kind, "run_id": self.s.run_id, "profile": self.p.profile, **kw}
        if self._log_path:
            with open(self._log_path, "a") as f:
                f.write(json.dumps(rec, default=str) + "\n")
