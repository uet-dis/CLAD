"""
AI detections subscriber — poll Kafka topic `ai.detections` qua Strimzi Kafka Bridge
HTTP API, đẩy vào ring buffer in-memory để CLAD UI hiển thị realtime.

Bridge endpoint mặc định: http://onap-strimzi-kafka-bridge-service.onap.svc.cluster.local:8080
Trong container backend (cluster network reachable), dùng ClusterIP/DNS đều OK.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from collections import deque
from typing import Optional

import httpx

log = logging.getLogger("ai_subscriber")

BRIDGE_URL    = os.environ.get(
    "KAFKA_BRIDGE_URL",
    "http://onap-strimzi-kafka-bridge-service.onap.svc.cluster.local:8080",
)
TOPIC         = os.environ.get("AI_DETECTIONS_TOPIC", "ai.detections")
# Group with startup timestamp suffix → mỗi lần backend restart, fresh group, tránh stuck offset
CONSUMER_GROUP = os.environ.get("AI_CONSUMER_GROUP") or f"pad-onap-backend-{int(time.time())}"
RING_SIZE     = int(os.environ.get("AI_RING_BUFFER", "256"))
POLL_TIMEOUT_MS = 5000


class AISubscriber:
    """Singleton — 1 background thread poll Bridge, fill ring buffer."""

    _instance: Optional["AISubscriber"] = None
    _cls_lock = threading.Lock()

    @classmethod
    def get(cls) -> "AISubscriber":
        if cls._instance is None:
            with cls._cls_lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def __init__(self):
        self._ring: deque[dict] = deque(maxlen=RING_SIZE)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.consumer_name = f"backend-{uuid.uuid4().hex[:8]}"
        self.consumer_uri:  Optional[str] = None
        self.status        = "stopped"
        self.last_error:   Optional[str] = None
        self.last_msg_at:  Optional[str] = None
        self.n_recv = 0

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ai-subscriber", daemon=True)
        self._thread.start()
        log.info("AISubscriber started — bridge=%s topic=%s", BRIDGE_URL, TOPIC)

    def stop(self):
        self._stop.set()
        if self.consumer_uri:
            try:
                httpx.delete(self.consumer_uri, timeout=3.0)
            except Exception:
                pass
        log.info("AISubscriber stopped")

    def recent(self, n: int = 50) -> list[dict]:
        with self._lock:
            items = list(self._ring)[-n:]
        return list(reversed(items))

    def info(self) -> dict:
        return {
            "bridge_url":     BRIDGE_URL,
            "topic":          TOPIC,
            "consumer_group": CONSUMER_GROUP,
            "consumer_name":  self.consumer_name,
            "status":         self.status,
            "last_error":     self.last_error,
            "last_msg_at":    self.last_msg_at,
            "n_received":     self.n_recv,
            "ring_current":   len(self._ring),
            "ring_size":      RING_SIZE,
        }

    # ── Internal ───────────────────────────────────────────────────────────

    def _run(self):
        backoff = 1.0
        while not self._stop.is_set():
            try:
                self._connect_consumer()
                self.status = "running"
                self.last_error = None
                backoff = 1.0
                self._poll_loop()
            except Exception as e:
                self.status = "error"
                self.last_error = f"{type(e).__name__}: {e}"
                log.warning("subscriber error: %s — retry in %.0fs", self.last_error, backoff)
                self._cleanup_consumer()
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 30.0)

    def _connect_consumer(self):
        # 1. Create consumer
        url = f"{BRIDGE_URL}/consumers/{CONSUMER_GROUP}"
        body = {
            "name":              self.consumer_name,
            "format":            "json",
            "auto.offset.reset": "latest",
            "enable.auto.commit": True,
        }
        r = httpx.post(url, json=body, timeout=10.0,
                       headers={"Content-Type": "application/vnd.kafka.v2+json"})
        if r.status_code == 409:
            # Consumer same name exists — delete + retry
            log.info("consumer %s exists, deleting", self.consumer_name)
            httpx.delete(f"{url}/instances/{self.consumer_name}", timeout=5.0)
            r = httpx.post(url, json=body, timeout=10.0,
                           headers={"Content-Type": "application/vnd.kafka.v2+json"})
        r.raise_for_status()
        data = r.json()
        self.consumer_uri = data["base_uri"]
        # Bridge có thể trả URI dùng DNS internal; trong container backend đã reach được, OK
        log.info("consumer created: %s", self.consumer_uri)

        # 2. Subscribe topic
        sub_url = f"{self.consumer_uri}/subscription"
        r = httpx.post(sub_url, json={"topics": [TOPIC]}, timeout=10.0,
                       headers={"Content-Type": "application/vnd.kafka.v2+json"})
        r.raise_for_status()
        log.info("subscribed to topic %s", TOPIC)

    def _poll_loop(self):
        records_url = f"{self.consumer_uri}/records"
        headers = {"Accept": "application/vnd.kafka.json.v2+json"}
        while not self._stop.is_set():
            try:
                r = httpx.get(records_url,
                              params={"timeout": POLL_TIMEOUT_MS, "max_bytes": 65536},
                              headers=headers,
                              timeout=POLL_TIMEOUT_MS / 1000 + 5)
                if r.status_code == 200:
                    records = r.json()
                    if records:
                        self._handle_records(records)
                elif r.status_code in (404, 410):
                    # Consumer expired — recreate
                    raise RuntimeError(f"consumer gone (HTTP {r.status_code})")
                else:
                    log.warning("poll HTTP %s: %s", r.status_code, r.text[:200])
                    time.sleep(2)
            except httpx.RequestError as e:
                raise RuntimeError(f"poll request fail: {e}")

    def _handle_records(self, records: list[dict]):
        with self._lock:
            for rec in records:
                payload = rec.get("value")
                if not isinstance(payload, dict):
                    continue
                self._ring.append(payload)
                self.n_recv += 1
                self.last_msg_at = payload.get("timestamp_utc") or time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def _cleanup_consumer(self):
        if self.consumer_uri:
            try:
                httpx.delete(self.consumer_uri, timeout=3.0)
            except Exception:
                pass
            self.consumer_uri = None
