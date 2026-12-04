#!/usr/bin/env python3
"""
Policy Engine microservice (ONAP Policy Framework layer)
=========================================================

Subscribes Kafka topic `ai.detections` (raw classification từ DCAE Analytics),
applies operational policy rules (class → tier → CNF profile), publishes
decision sang topic `policy.cl.management` (consumed by Dispatcher/SO).

Đây là implementation lightweight tinh thần ONAP APEX/PDP — tách logic tier
decision khỏi DCAE Analytics layer theo canonical separation:

  Telemetry → VES → DCAE Analytics (ML) → raw classification
                          ↓ ai.detections
                   Policy Framework (this μservice — tier rule)
                          ↓ policy.cl.management
                   SO / Dispatcher → MultiCloud → helm install

Operational rule (tương đương APEX TOSCA policy):
  IF predicted_class IN ('Syn','UDP','LDAP','MSSQL','NetBIOS','Portmap')
    AND confidence >= CONFIDENCE_T3
    THEN tier=3, action=MITIGATE, cnf_profile=cnf-scrubber
  IF predicted_class == 'UDPLag' AND confidence >= CONFIDENCE_T4
    THEN tier=4, action=ISOLATE, cnf_profile=cnf-blackhole
  ELSE
    tier=0, action=MONITOR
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

from kafka import KafkaConsumer, KafkaProducer

BOOTSTRAP      = os.environ.get("KAFKA_BOOTSTRAP",
                                "onap-strimzi-kafka-bootstrap.onap.svc.cluster.local:9092")
KAFKA_USER     = os.environ.get("KAFKA_USER", "pad-onap-policy-ku")
PASSWORD_FILE  = os.environ.get("KAFKA_PASSWORD_FILE", "/etc/kafka-creds/password")
GROUP_ID       = os.environ.get("KAFKA_GROUP", "pad-onap-policy")
TOPIC_IN       = os.environ.get("TOPIC_IN",  "ai.detections")
TOPIC_OUT      = os.environ.get("TOPIC_OUT", "policy.cl.management")
LOG_LEVEL      = os.environ.get("LOG_LEVEL", "INFO").upper()
CONFIDENCE_T3  = float(os.environ.get("CONFIDENCE_T3", "0.30"))   # cao gây sai false negative
CONFIDENCE_T4  = float(os.environ.get("CONFIDENCE_T4", "0.40"))

logging.basicConfig(level=LOG_LEVEL,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("policy_engine")

# ─── Operational rules (TOSCA-equivalent) ──────────────────────────────────

CLASS_TO_CNF: dict[str, dict] = {
    "BENIGN":  {"cnf_profile": None,            "action": "MONITOR"},
    "LDAP":    {"cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "MSSQL":   {"cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "NetBIOS": {"cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "Portmap": {"cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "UDP":     {"cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "Syn":     {"cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "UDPLag":  {"cnf_profile": "cnf-blackhole", "action": "ISOLATE"},
}


def decide_tier(cls: str, confidence: float) -> dict:
    """Operational policy rule — equivalent của APEX TOSCA decision logic."""
    if cls == "UDPLag" and confidence >= CONFIDENCE_T4:
        return {"tier": 4, **CLASS_TO_CNF["UDPLag"]}
    if cls in ("Syn", "UDP", "LDAP", "MSSQL", "NetBIOS", "Portmap") and confidence >= CONFIDENCE_T3:
        return {"tier": 3, **CLASS_TO_CNF.get(cls, {"cnf_profile": None, "action": "UNKNOWN"})}
    # BENIGN hoặc confidence quá thấp
    return {"tier": 0, "cnf_profile": None, "action": "MONITOR"}


# ─── Build decision event (ONAP POLICY-CL-MGT schema-inspired) ────────────

def build_policy_event(ai_event: dict, decision: dict) -> dict:
    """Output format gần với ONAP CLAMP POLICY-CL-MGT topic schema."""
    return {
        "closedLoopEventClient":  "pad-onap-policy",
        "policyVersion":          "1.0.0",
        "policyName":             "operational.pad.ddos",
        "policyScope":            "ddos-defense",
        "targetType":             "VNF",
        "AAI":                    {
            "vnf-id":             ai_event.get("source_event_id"),
            "vnf-name":           ai_event.get("source_name"),
        },
        "closedLoopAlarmStart":   ai_event.get("timestamp_utc"),
        "closedLoopEventStatus":  "ONSET" if decision["tier"] > 0 else "ABATED",
        "closedLoopControlName":  f"PAD-ONAP-DDoS-Tier{decision['tier']}",
        "version":                "1.0.2",
        "requestID":              str(uuid.uuid4()),
        "timestamp_utc":          datetime.now(timezone.utc).isoformat(),
        "source_event_id":        ai_event.get("event_id"),
        # PAD-ONAP-specific extension (SO/Dispatcher consume)
        "decision": {
            "predicted_class":    ai_event.get("detection", {}).get("predicted_class"),
            "confidence":         ai_event.get("detection", {}).get("confidence"),
            "tier":               decision["tier"],
            "action":             decision["action"],
            "cnf_profile":        decision["cnf_profile"],
        },
    }


# ─── Kafka helpers ─────────────────────────────────────────────────────────

_COMMON = dict(security_protocol="SASL_PLAINTEXT",
               sasl_mechanism="SCRAM-SHA-512",
               api_version=(3, 7, 0))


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
        **_COMMON,
    )


def make_producer(password: str) -> KafkaProducer:
    return KafkaProducer(
        bootstrap_servers=[BOOTSTRAP],
        sasl_plain_username=KAFKA_USER,
        sasl_plain_password=password,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        acks=1, linger_ms=20,
        **_COMMON,
    )


# ─── Main loop ─────────────────────────────────────────────────────────────

def main():
    log.info("Policy Engine starting — in=%s out=%s thresholds T3=%.2f T4=%.2f",
             TOPIC_IN, TOPIC_OUT, CONFIDENCE_T3, CONFIDENCE_T4)
    password = Path(PASSWORD_FILE).read_text().strip()
    consumer = make_consumer(password)
    producer = make_producer(password)
    log.info("Subscribed; waiting events")

    stop = {"v": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(v=True))
    signal.signal(signal.SIGINT,  lambda *_: stop.update(v=True))

    n_recv = n_pub = n_skip = 0
    last_log = time.time()
    try:
        for msg in consumer:
            if stop["v"]:
                break
            n_recv += 1
            ev = msg.value or {}
            det = ev.get("detection") or {}
            cls = det.get("predicted_class")
            conf = float(det.get("confidence", 0))
            if not cls:
                n_skip += 1
                continue
            decision = decide_tier(cls, conf)
            out_ev = build_policy_event(ev, decision)
            producer.send(TOPIC_OUT,
                          key=json.dumps(ev.get("source_name", "unknown")).encode(),
                          value=out_ev)
            n_pub += 1
            log.info("policy %s conf=%.3f → tier=%d action=%s cnf=%s",
                     cls, conf, decision["tier"], decision["action"], decision["cnf_profile"])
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
        log.info("Stopped. recv=%d skip=%d pub=%d", n_recv, n_skip, n_pub)


if __name__ == "__main__":
    main()
