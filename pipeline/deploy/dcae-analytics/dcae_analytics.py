#!/usr/bin/env python3
"""
DCAE Analytics microservice — PAD-ONAP
=======================================

Subscribe Kafka topic `unauthenticated.VES_MEASUREMENT_OUTPUT`, parse VES event
măng 42 traffic features (additionalFields), predict bằng XGBoost model của Mạnh,
publish AI detection event lên Kafka topic `ai.detections`.

Đây là implementation đúng ONAP canonical: model nằm trong DCAE analytics layer,
không phải trong control panel UI.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import xgboost as xgb
from kafka import KafkaConsumer, KafkaProducer

# ─── Config ────────────────────────────────────────────────────────────────

BOOTSTRAP      = os.environ.get("KAFKA_BOOTSTRAP",
                                "onap-strimzi-kafka-bootstrap.onap.svc.cluster.local:9092")
KAFKA_USER     = os.environ.get("KAFKA_USER", "pad-onap-dcae-ku")
PASSWORD_FILE  = os.environ.get("KAFKA_PASSWORD_FILE", "/etc/kafka-creds/password")
GROUP_ID       = os.environ.get("KAFKA_GROUP", "pad-onap-dcae")
TOPIC_IN       = os.environ.get("TOPIC_IN",  "unauthenticated.VES_MEASUREMENT_OUTPUT")
TOPIC_OUT      = os.environ.get("TOPIC_OUT", "ai.detections")
MODEL_DIR      = Path(os.environ.get("ML_MODEL_DIR", "/app/manh_models"))
LOG_LEVEL      = os.environ.get("LOG_LEVEL", "INFO").upper()
SOURCE_FILTER  = os.environ.get("SOURCE_FILTER", "pad-onap-collector")  # only events from our collector

logging.basicConfig(level=LOG_LEVEL,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("dcae_analytics")

CLASS_TO_CNF: dict[str, dict] = {
    "BENIGN":  {"tier": 0, "cnf_profile": None,            "action": "MONITOR"},
    "LDAP":    {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "MSSQL":   {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "NetBIOS": {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "Portmap": {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "UDP":     {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "Syn":     {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "UDPLag":  {"tier": 4, "cnf_profile": "cnf-blackhole", "action": "ISOLATE"},
}


# ─── Model loader ──────────────────────────────────────────────────────────

class Model:
    def __init__(self, model_dir: Path):
        log.info("Loading XGB model from %s", model_dir)
        self.feature_names: list[str] = list(joblib.load(model_dir / "xgb_day2_v11_features.pkl"))
        self.le = joblib.load(model_dir / "xgb_day2_v11_le.pkl")
        self.classes = [str(c) for c in self.le.classes_]
        self.booster = xgb.Booster()
        self.booster.load_model(str(model_dir / "xgb_day2_v11_model.ubj"))
        log.info("Model ready: %d features, %d classes %s",
                 len(self.feature_names), len(self.classes), self.classes)

    def predict(self, features: dict) -> dict:
        x = np.array([float(features.get(n, 0.0)) for n in self.feature_names],
                     dtype=np.float32).reshape(1, -1)
        t0 = time.perf_counter()
        dm = xgb.DMatrix(x, feature_names=self.feature_names)
        probs = self.booster.predict(dm)[0]
        ms = (time.perf_counter() - t0) * 1000.0

        best_idx = int(np.argmax(probs))
        cls      = self.classes[best_idx]
        mapping  = CLASS_TO_CNF.get(cls, {"tier": 0, "cnf_profile": None, "action": "UNKNOWN"})
        return {
            "predicted_class": cls,
            "confidence":      float(probs[best_idx]),
            "class_probs":     {self.classes[i]: float(p) for i, p in enumerate(probs)},
            "tier":            mapping["tier"],
            "cnf_profile":     mapping["cnf_profile"],
            "action":          mapping["action"],
            "inference_ms":    ms,
        }


# ─── VES event parser ──────────────────────────────────────────────────────

def extract_features(ves_event: dict) -> tuple[dict, dict] | None:
    """
    Parse VES 7.x measurement event của collector.
    Trả (features_dict, meta) nếu hợp lệ, None nếu skip.
    """
    try:
        ev = ves_event.get("event", ves_event)
        hdr = ev.get("commonEventHeader") or {}
        meas = ev.get("measurementFields") or {}
        # Filter: chỉ xử lý event từ collector của ta
        if SOURCE_FILTER and hdr.get("reportingEntityName") != SOURCE_FILTER:
            return None
        addl = meas.get("additionalFields") or {}
        if not addl:
            return None
        # Strimzi `additionalFields` đã là dict {key: str} → convert float
        features = {k: float(v) for k, v in addl.items()}
        meta = {
            "event_id":      hdr.get("eventId"),
            "source_name":   hdr.get("sourceName"),
            "start_us":      hdr.get("startEpochMicrosec"),
            "last_us":       hdr.get("lastEpochMicrosec"),
            "victim_meta":   _extract_object(meas, "meta"),
        }
        return features, meta
    except Exception as e:
        log.warning("parse VES event fail: %s", e)
        return None


def _extract_object(meas: dict, name: str) -> dict:
    for obj in (meas.get("additionalObjects") or []):
        if obj.get("objectName") == name:
            ins = (obj.get("objectInstances") or [{}])[0].get("objectInstance") or {}
            return ins
    return {}


# ─── AI detection event builder ────────────────────────────────────────────

def build_ai_event(features: dict, meta: dict, pred: dict) -> dict:
    return {
        "event_id":      str(uuid.uuid4()),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_event_id": meta.get("event_id"),
        "source_name":     meta.get("source_name"),
        "schema_version": "1.0",
        "model_version":  "xgb_day2_v11",
        "detection":      pred,
        "victim_meta":    meta.get("victim_meta", {}),
        "features_in":    features,
    }


# ─── Kafka helpers ─────────────────────────────────────────────────────────

_KAFKA_COMMON = dict(
    security_protocol="SASL_PLAINTEXT",
    sasl_mechanism="SCRAM-SHA-512",
    api_version=(3, 7, 0),       # skip version probe (Strimzi 3.x compatible)
)


def make_consumer(password: str) -> KafkaConsumer:
    return KafkaConsumer(
        TOPIC_IN,
        bootstrap_servers=[BOOTSTRAP],
        group_id=GROUP_ID,
        sasl_plain_username=KAFKA_USER,
        sasl_plain_password=password,
        auto_offset_reset="latest",
        enable_auto_commit=True,
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        # consumer_timeout_ms default = -1 (block indefinitely) — ĐỪNG set 0
        **_KAFKA_COMMON,
    )


def make_producer(password: str) -> KafkaProducer:
    return KafkaProducer(
        bootstrap_servers=[BOOTSTRAP],
        sasl_plain_username=KAFKA_USER,
        sasl_plain_password=password,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        acks=1,
        linger_ms=20,
        **_KAFKA_COMMON,
    )


# ─── Main loop ─────────────────────────────────────────────────────────────

def main():
    log.info("DCAE Analytics starting — bootstrap=%s topic_in=%s topic_out=%s",
             BOOTSTRAP, TOPIC_IN, TOPIC_OUT)
    password = Path(PASSWORD_FILE).read_text().strip()
    if not password:
        raise RuntimeError(f"Empty password file {PASSWORD_FILE}")
    log.info("Kafka credentials loaded (user=%s)", KAFKA_USER)

    model = Model(MODEL_DIR)

    consumer = make_consumer(password)
    producer = make_producer(password)
    log.info("Subscribed to %s — waiting events", TOPIC_IN)

    stop = {"v": False}
    def _shutdown(*_):
        log.info("Shutdown signal received")
        stop["v"] = True
    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT,  _shutdown)

    n_recv = n_skip = n_pub = 0
    last_log = time.time()
    try:
        for msg in consumer:
            if stop["v"]:
                break
            n_recv += 1
            parsed = extract_features(msg.value)
            if parsed is None:
                n_skip += 1
                continue
            features, meta = parsed
            pred = model.predict(features)
            event = build_ai_event(features, meta, pred)
            # key phải là JSON-encoded để Kafka Bridge format=json parse được
            key_str = json.dumps(meta.get("source_name") or "unknown")
            producer.send(TOPIC_OUT, key=key_str.encode("utf-8"), value=event)
            n_pub += 1
            log.info("predict %s conf=%.3f tier=%d cnf=%s ms=%.1f",
                     pred["predicted_class"], pred["confidence"], pred["tier"],
                     pred["cnf_profile"], pred["inference_ms"])

            if time.time() - last_log > 30:
                log.info("stats: recv=%d skip=%d pub=%d", n_recv, n_skip, n_pub)
                last_log = time.time()
    finally:
        try:
            producer.flush(timeout=5); producer.close()
        except Exception:
            pass
        try:
            consumer.close()
        except Exception:
            pass
        log.info("Stopped. Totals: recv=%d skip=%d pub=%d", n_recv, n_skip, n_pub)


if __name__ == "__main__":
    main()
