"""
CNF Dispatcher — đọc AI events từ AISubscriber ring buffer, khi gặp tier >= 3
trigger `helm install` cho CNF mitigation tương ứng vào ns onap-cnf.

Mỗi (predicted_class, target) chỉ trigger 1 lần trong cooldown window 60s
(dedup) — tránh spawn nhiều CNF instance cho cùng attack pattern.

Approach: thẳng `helm install` (bypass MultiCloud /v1/instance) để demo nhanh
và predictable. MultiCloud chart RB đã onboard sẵn ở `cnf-scrubber/1.1.0` và
`cnf-blackhole/1.0.0` — coi như "đăng ký onboard", còn instantiation đi shortcut
qua kubeconfig của host.
"""
from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

from app.lib.policy_subscriber import PolicySubscriber

log = logging.getLogger("dispatcher")

HELM_BIN          = os.environ.get("HELM_BIN",     "helm")
KUBECTL_BIN       = os.environ.get("KUBECTL_BIN",  "kubectl")
KUBE_CONTEXT      = os.environ.get("KUBE_CONTEXT", "")
HELM_CHART_DIR    = os.environ.get("HELM_CHART_DIR", "/app/helm")
CNF_NAMESPACE     = os.environ.get("CNF_NAMESPACE", "onap-cnf")
COOLDOWN_S        = float(os.environ.get("CNF_COOLDOWN_S", "60"))
POLL_INTERVAL_S   = float(os.environ.get("DISPATCHER_POLL_S", "2"))
EVENT_LOG_SIZE    = 256

# Canonical ONAP MultiCloud K8s plugin instantiation
INSTALL_MODE       = os.environ.get("INSTALL_MODE", "multicloud")  # "multicloud" | "helm"
MULTICLOUD_K8S_URL = os.environ.get("MULTICLOUD_K8S_URL", "http://10.10.6.231:30498")
MC_CLOUD_REGION    = os.environ.get("MC_CLOUD_REGION", "k3s-builder-232")
RB_VERSIONS = {
    "cnf-scrubber":  os.environ.get("RB_VERSION_SCRUBBER",  "1.2.0"),
    "cnf-blackhole": os.environ.get("RB_VERSION_BLACKHOLE", "1.1.0"),
}

# Mapping CNF profile → chart name (dir tên trong HELM_CHART_DIR)
CHART_FOR_PROFILE = {
    "cnf-scrubber":  "cnf-scrubber",
    "cnf-blackhole": "cnf-blackhole",
}


@dataclass
class TimelineEntry:
    ts:              str           # ISO timestamp
    kind:            str           # "ai_event" | "dispatch_skip" | "helm_install" | "multicloud_install" | "helm_error" | "pod_ready"
    event_id:        Optional[str] = None
    predicted_class: Optional[str] = None
    confidence:      Optional[float] = None
    tier:            Optional[int] = None
    cnf_profile:     Optional[str] = None
    release_name:    Optional[str] = None
    detail:          str = ""


class Dispatcher:
    """Singleton background worker."""

    _instance: Optional["Dispatcher"] = None
    _cls_lock = threading.Lock()

    @classmethod
    def get(cls) -> "Dispatcher":
        if cls._instance is None:
            with cls._cls_lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def __init__(self):
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock  = threading.RLock()
        self._last_event_id_handled: Optional[str] = None
        self._cooldown: dict[str, float] = {}    # cnf_profile → unix timestamp ok-from
        self._timeline: deque[TimelineEntry] = deque(maxlen=EVENT_LOG_SIZE)
        self.n_dispatched = 0
        self.n_skipped    = 0
        self.last_dispatch_at: Optional[str] = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="dispatcher", daemon=True)
        self._thread.start()
        log.info("Dispatcher started — cooldown=%.0fs chart_dir=%s ns=%s",
                 COOLDOWN_S, HELM_CHART_DIR, CNF_NAMESPACE)

    def stop(self):
        self._stop.set()
        log.info("Dispatcher stopped")

    def info(self) -> dict:
        return {
            "running":        bool(self._thread and self._thread.is_alive()),
            "cooldown_s":     COOLDOWN_S,
            "install_mode":   INSTALL_MODE,
            "multicloud_url": MULTICLOUD_K8S_URL,
            "cloud_region":   MC_CLOUD_REGION,
            "helm_chart_dir": HELM_CHART_DIR,
            "cnf_namespace":  CNF_NAMESPACE,
            "n_dispatched":   self.n_dispatched,
            "n_skipped":      self.n_skipped,
            "last_dispatch_at": self.last_dispatch_at,
            "cooldown_state": {k: int(max(0, v - time.time())) for k, v in self._cooldown.items()},
        }

    def pause_cnf(self, cnf_profile: str, seconds: int = 300):
        """Manual pause: chặn dispatcher auto re-install trong N giây.
        Dùng khi user vừa uninstall manually qua UI → tránh re-install ngay."""
        with self._lock:
            self._cooldown[cnf_profile] = time.time() + seconds
        self._record(
            kind="dispatch_skip", event_id=None,
            predicted_class=None, confidence=None, tier=None, cnf_profile=cnf_profile,
            detail=f"manually paused for {seconds}s",
        )
        log.info("pause_cnf %s for %ds", cnf_profile, seconds)

    def resume_cnf(self, cnf_profile: str):
        with self._lock:
            self._cooldown.pop(cnf_profile, None)
        log.info("resume_cnf %s — cooldown cleared", cnf_profile)

    def timeline(self, n: int = 50) -> list[dict]:
        with self._lock:
            items = list(self._timeline)[-n:]
        return [asdict(e) for e in reversed(items)]

    # ── Internal ───────────────────────────────────────────────────────────

    def _run(self):
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception as e:
                log.warning("dispatcher tick error: %s", e, exc_info=True)
            self._stop.wait(POLL_INTERVAL_S)

    def _tick(self):
        # The CLAD controller owns mitigation decisions while an experiment run is active.
        from app.lib.controller import Controller
        if Controller.get().s.active:
            return
        # Canonical source: Policy Framework decision (policy.cl.management topic)
        # — NOT raw ai.detections. Policy Engine đã apply tier rule.
        recent = PolicySubscriber.get().recent(50)
        for raw in reversed(recent):
            ev = self._flatten(raw)
            if ev is None:
                continue
            ev_id = ev.get("event_id")
            if not ev_id or ev_id == self._last_event_id_handled:
                continue
            self._handle(ev)
            self._last_event_id_handled = ev_id

    @staticmethod
    def _flatten(p: dict) -> Optional[dict]:
        # Policy event shape: {requestID, decision: {predicted_class, tier, ...}}
        if "decision" in p and isinstance(p["decision"], dict):
            d = p["decision"]
            return {
                "event_id":        p.get("requestID") or p.get("source_event_id"),
                "timestamp_utc":   p.get("timestamp_utc") or p.get("closedLoopAlarmStart"),
                "predicted_class": d.get("predicted_class"),
                "confidence":      d.get("confidence"),
                "tier":            d.get("tier"),
                "cnf_profile":     d.get("cnf_profile"),
                "action":          d.get("action"),
            }
        # Backward-compat: raw ai.detections shape
        if "detection" in p and isinstance(p["detection"], dict):
            det = p["detection"]
            return {
                "event_id":        p.get("event_id"),
                "timestamp_utc":   p.get("timestamp_utc"),
                "predicted_class": det.get("predicted_class"),
                "confidence":      det.get("confidence"),
                "tier":            det.get("tier"),
                "cnf_profile":     det.get("cnf_profile"),
                "action":          det.get("action"),
            }
        return p if "predicted_class" in p else None

    def _record(self, **kwargs):
        kwargs.setdefault("ts", datetime.now(timezone.utc).isoformat())
        with self._lock:
            self._timeline.append(TimelineEntry(**kwargs))

    def _handle(self, ev: dict):
        # Always log the AI event arrival
        self._record(
            kind="ai_event", event_id=ev.get("event_id"),
            predicted_class=ev.get("predicted_class"),
            confidence=ev.get("confidence"), tier=ev.get("tier"),
            cnf_profile=ev.get("cnf_profile"),
            detail=f"conf={ev.get('confidence', 0):.3f} action={ev.get('action')}",
        )

        tier  = ev.get("tier") or 0
        cnf   = ev.get("cnf_profile")
        if tier < 3 or not cnf:
            return  # BENIGN or no mitigation needed

        now = time.time()
        if self._cooldown.get(cnf, 0) > now:
            self.n_skipped += 1
            remaining = int(self._cooldown[cnf] - now)
            self._record(
                kind="dispatch_skip", event_id=ev.get("event_id"),
                predicted_class=ev.get("predicted_class"),
                confidence=ev.get("confidence"), tier=tier, cnf_profile=cnf,
                detail=f"cooldown — {remaining}s remaining",
            )
            return

        # Skip if CNF already deployed (avoid Service/Deployment name conflict on MultiCloud re-install)
        if self._cnf_already_active(cnf):
            self.n_skipped += 1
            self._record(
                kind="dispatch_skip", event_id=ev.get("event_id"),
                predicted_class=ev.get("predicted_class"),
                confidence=ev.get("confidence"), tier=tier, cnf_profile=cnf,
                detail=f"{cnf} already active — mitigation in place",
            )
            # Keep cooldown to suppress immediate re-fire
            self._cooldown[cnf] = now + COOLDOWN_S
            return

        # Trigger helm install
        chart = CHART_FOR_PROFILE.get(cnf)
        if not chart:
            log.warning("no chart mapping for cnf_profile=%s", cnf)
            return

        release = cnf  # release-name = cnf-scrubber / cnf-blackhole
        installer = self._multicloud_install if INSTALL_MODE == "multicloud" else self._helm_install
        if installer(release, chart, ev):
            self._cooldown[cnf] = now + COOLDOWN_S
            self.n_dispatched += 1
            self.last_dispatch_at = datetime.now(timezone.utc).isoformat()

    def _cnf_already_active(self, cnf_profile: str) -> bool:
        """Query k8s cluster (cross-ns) for pod label pad-onap/cnf=<suffix>.
        Returns True if at least 1 Running pod exists for this CNF profile."""
        suffix = cnf_profile.replace("cnf-", "")
        cmd = [KUBECTL_BIN]
        if KUBE_CONTEXT:
            cmd += ["--context", KUBE_CONTEXT]
        cmd += ["get", "pods", "-A", "-l", f"pad-onap/cnf={suffix}",
                "-o", "jsonpath={.items[*].metadata.deletionTimestamp}{.items[*].status.phase}"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            # If output contains "Running" without deletion → CNF active
            return "Running" in r.stdout and r.stdout.startswith("Running")
        except Exception:
            return False

    def _multicloud_install(self, release: str, chart_name: str, ev: dict) -> bool:
        """Canonical ONAP path: POST MultiCloud K8s /v1/instance.
        Plugin tự render Helm chart + kubectl apply lên cloud-region target.
        Nhanh hơn helm subprocess vì không cần wait local."""
        import httpx
        rb_version = RB_VERSIONS.get(chart_name, "1.0.0")
        body = {
            "rb-name":      chart_name,
            "rb-version":   rb_version,
            "profile-name": "default",
            "cloud-region": MC_CLOUD_REGION,
            "labels": {
                "pad-onap/predicted-class": str(ev.get("predicted_class", "")),
                "pad-onap/tier":            str(ev.get("tier", 0)),
                "pad-onap/cnf":             chart_name.replace("cnf-", ""),
                "pad-onap/source":          "policy-dispatcher",
                "pad-onap/ai-event-id":     str(ev.get("event_id", "")),
            },
        }
        url = f"{MULTICLOUD_K8S_URL}/v1/instance"
        log.info("multicloud POST %s rb=%s/%s region=%s", url, chart_name, rb_version, MC_CLOUD_REGION)
        try:
            t0 = time.time()
            r = httpx.post(url, json=body, timeout=15)
            took = int((time.time() - t0) * 1000)
            if r.status_code in (200, 201):
                data = r.json()
                inst_id = data.get("id", "?")
                ns      = data.get("namespace", "?")
                resources = data.get("resources", [])
                self._record(
                    kind="multicloud_install", event_id=ev.get("event_id"),
                    predicted_class=ev.get("predicted_class"),
                    confidence=ev.get("confidence"), tier=ev.get("tier"),
                    cnf_profile=ev.get("cnf_profile"),
                    release_name=inst_id,
                    detail=f"OK in {took}ms — instance={inst_id} ns={ns} resources={len(resources)} via MultiCloud /v1/instance",
                )
                log.info("multicloud install OK (%dms) instance=%s ns=%s resources=%d",
                         took, inst_id, ns, len(resources))
                return True
            else:
                self._record(
                    kind="helm_error", event_id=ev.get("event_id"),
                    cnf_profile=ev.get("cnf_profile"),
                    release_name=release,
                    detail=f"MultiCloud HTTP {r.status_code}: {r.text[:200]}",
                )
                log.warning("multicloud install FAIL HTTP %s: %s", r.status_code, r.text[:200])
                return False
        except Exception as e:
            log.warning("multicloud install exception: %s", e)
            self._record(kind="helm_error", event_id=ev.get("event_id"),
                         cnf_profile=ev.get("cnf_profile"), release_name=release,
                         detail=f"{type(e).__name__}: {e}")
            return False

    def _helm_install(self, release: str, chart_name: str, ev: dict) -> bool:
        chart_path = f"{HELM_CHART_DIR}/{chart_name}"
        cmd = [HELM_BIN, "upgrade", "--install", release, chart_path,
               "-n", CNF_NAMESPACE,
               "--wait", "--timeout", "60s",
               "--set", f"ai_event.event_id={ev.get('event_id','')}",
               "--set", f"ai_event.predicted_class={ev.get('predicted_class','')}",
               "--set", f"ai_event.confidence={ev.get('confidence',0)}",
               "--set", f"ai_event.tier={ev.get('tier',0)}"]
        if KUBE_CONTEXT:
            cmd[2:2] = ["--kube-context", KUBE_CONTEXT]
        log.info("helm install: %s", " ".join(cmd))
        try:
            t0 = time.time()
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            took = int((time.time() - t0) * 1000)
            if r.returncode == 0:
                self._record(
                    kind="helm_install", event_id=ev.get("event_id"),
                    predicted_class=ev.get("predicted_class"),
                    confidence=ev.get("confidence"), tier=ev.get("tier"),
                    cnf_profile=ev.get("cnf_profile"),
                    release_name=release,
                    detail=f"OK in {took}ms — release={release} ns={CNF_NAMESPACE}",
                )
                log.info("helm install %s OK (%dms)", release, took)
                return True
            else:
                self._record(
                    kind="helm_error", event_id=ev.get("event_id"),
                    predicted_class=ev.get("predicted_class"),
                    confidence=ev.get("confidence"), tier=ev.get("tier"),
                    cnf_profile=ev.get("cnf_profile"),
                    release_name=release,
                    detail=f"exit={r.returncode}: {(r.stderr or r.stdout)[:200]}",
                )
                log.warning("helm install %s FAIL: %s", release, r.stderr[:200])
                return False
        except subprocess.TimeoutExpired:
            self._record(
                kind="helm_error", event_id=ev.get("event_id"),
                cnf_profile=ev.get("cnf_profile"),
                release_name=release, detail="helm timeout 90s",
            )
            return False
        except Exception as e:
            log.warning("helm install exception: %s", e)
            return False
