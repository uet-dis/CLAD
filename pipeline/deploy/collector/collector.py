#!/usr/bin/env python3
"""
Sidecar collector — capture traffic vào victim pod, extract 42 features (XGB v11
schema của Mạnh), POST VES event lên DCAE-VES Collector mỗi 5 giây.

Sniffs `eth0` của pod-mate (vì sidecar share network namespace với main container).
Khi không có traffic, không emit event (giảm noise).
"""
from __future__ import annotations

import collections
import datetime
import json
import logging
import os
import statistics
import threading
import time
import uuid

import requests
from urllib.parse import urlparse

from scapy.all import sniff, get_if_addr, IP, TCP, UDP

# ─── Config ────────────────────────────────────────────────────────────────

IFACE          = os.environ.get("CAPTURE_IFACE",   "eth0")
WINDOW_S       = float(os.environ.get("WINDOW_S",  "5"))
VES_URL        = os.environ.get(
    "VES_URL",
    "http://onap-dcae-ves-collector.onap.svc.cluster.local:8443/eventListener/v7",
)
SOURCE_NAME    = os.environ.get("SOURCE_NAME",     "pad-onap-collector")
REPORTING_ENTY = os.environ.get("REPORTING_ENTITY", "pad-onap-collector")
LOG_LEVEL      = os.environ.get("LOG_LEVEL", "INFO").upper()
# Victim address: packets whose destination is this pod are "forward" (toward victim).
POD_IP         = os.environ.get("POD_IP") or get_if_addr(IFACE)
# Exclude the collector's own VES uploads from the capture.
_ves           = urlparse(VES_URL)
VES_PORT       = _ves.port or (443 if _ves.scheme == "https" else 80)
BPF_FILTER     = os.environ.get("BPF_FILTER", f"ip and not port {VES_PORT}")

logging.basicConfig(level=LOG_LEVEL, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("collector")

# ─── Flow record per 5s window ─────────────────────────────────────────────

class FlowAgg:
    """Aggregate metrics cho 1 cửa sổ 5s; flush khi window đóng."""

    def __init__(self):
        self.lock     = threading.Lock()
        self.t_start  = time.time()
        self.fwd_lens: list[int]   = []     # packet len attacker→victim
        self.bwd_lens: list[int]   = []     # packet len victim→attacker
        self.fwd_iats: list[float] = []
        self.bwd_iats: list[float] = []
        self.last_fwd_ts: float = 0.0
        self.last_bwd_ts: float = 0.0
        self.syn_count = 0
        self.ack_count = 0
        self.psh_count = 0
        self.protos: collections.Counter = collections.Counter()
        self.fwd_winsize: list[int] = []
        self.bwd_winsize: list[int] = []
        self.dst_ports: collections.Counter = collections.Counter()
        self.src_ports: collections.Counter = collections.Counter()
        self.fwd_header_len = 0
        self.bwd_header_len = 0
        # "fwd" = packet whose destination is this pod (POD_IP)
        self.victim_ips: set[str] = set()

    def add_packet(self, pkt):
        if IP not in pkt:
            return
        ip   = pkt[IP]
        plen = len(pkt)
        now  = time.time()
        proto = ip.proto    # 6=TCP, 17=UDP, 1=ICMP

        with self.lock:
            self.protos[proto] += 1
            to_victim = ip.dst == POD_IP
            self.victim_ips.add(POD_IP)
            if to_victim:
                self.fwd_lens.append(plen)
                if self.last_fwd_ts:
                    self.fwd_iats.append((now - self.last_fwd_ts) * 1e6)   # μs
                self.last_fwd_ts = now
                if TCP in pkt:
                    self.fwd_header_len += pkt[TCP].dataofs * 4
            else:
                self.bwd_lens.append(plen)
                if self.last_bwd_ts:
                    self.bwd_iats.append((now - self.last_bwd_ts) * 1e6)
                self.last_bwd_ts = now
                if TCP in pkt:
                    self.bwd_header_len += pkt[TCP].dataofs * 4

            if TCP in pkt:
                flags = int(pkt[TCP].flags)
                if flags & 0x02: self.syn_count += 1
                if flags & 0x10: self.ack_count += 1
                if flags & 0x08: self.psh_count += 1
                self.fwd_winsize.append(int(pkt[TCP].window))
                self.dst_ports[pkt[TCP].dport] += 1
                self.src_ports[pkt[TCP].sport] += 1
            elif UDP in pkt:
                self.dst_ports[pkt[UDP].dport] += 1
                self.src_ports[pkt[UDP].sport] += 1

    def to_features(self) -> dict:
        """Convert aggregate → 42 feature dict matching XGB v11 schema."""
        with self.lock:
            duration_us  = (time.time() - self.t_start) * 1e6
            total_fwd    = len(self.fwd_lens)
            total_bwd    = len(self.bwd_lens)
            all_lens     = self.fwd_lens + self.bwd_lens
            total_bytes  = sum(all_lens) if all_lens else 0
            fwd_bytes    = sum(self.fwd_lens) if self.fwd_lens else 0
            bwd_bytes    = sum(self.bwd_lens) if self.bwd_lens else 0

            def safe_mean(a):  return float(statistics.fmean(a)) if a else 0.0
            def safe_std(a):   return float(statistics.pstdev(a)) if len(a) > 1 else 0.0
            def safe_var(a):   return float(statistics.pvariance(a)) if len(a) > 1 else 0.0
            def safe_min(a):   return float(min(a)) if a else 0.0
            def safe_max(a):   return float(max(a)) if a else 0.0

            pkt_len_mean = safe_mean(all_lens)
            pkt_len_std  = safe_std(all_lens)
            pkt_len_var  = safe_var(all_lens)
            pkt_len_max  = safe_max(all_lens)
            pkt_len_min  = safe_min(all_lens)

            duration_s = max(duration_us / 1e6, 1e-6)
            flow_bytes_s = total_bytes / duration_s
            flow_pkts_s  = (total_fwd + total_bwd) / duration_s
            fwd_pkts_s   = total_fwd / duration_s
            bwd_pkts_s   = total_bwd / duration_s

            flow_iat_all = self.fwd_iats + self.bwd_iats
            flow_iat_mean = safe_mean(flow_iat_all)

            return {
                "Packet Length Mean":         pkt_len_mean,
                "Subflow Fwd Bytes":          fwd_bytes,
                "Flow Bytes/s":               flow_bytes_s,
                "Fwd Packets/s":              fwd_pkts_s,
                "ACK Flag Count":              self.ack_count,
                "Flow IAT Mean":              flow_iat_mean,
                "Init_Win_bytes_forward":     safe_mean(self.fwd_winsize),
                "Flow Duration":              duration_us,
                "Packet Length Std":          pkt_len_std,
                "Fwd Packet Length Std":      safe_std(self.fwd_lens),
                "Bwd Packet Length Min":      safe_min(self.bwd_lens),
                "Packet Length Variance":     pkt_len_var,
                "Bwd Packet Length Mean":     safe_mean(self.bwd_lens),
                "Fwd Header Length":          self.fwd_header_len,
                "Bwd Packets/s":              bwd_pkts_s,
                "min_seg_size_forward":       20.0 if self.fwd_lens else 0.0,
                "Down/Up Ratio":              (total_bwd / total_fwd) if total_fwd else 0.0,
                "Init_Win_bytes_backward":    safe_mean(self.bwd_winsize),
                "Bwd Packet Length Max":      safe_max(self.bwd_lens),
                "Subflow Fwd Packets":        total_fwd,
                "Subflow Bwd Packets":        total_bwd,
                "Bwd IAT Total":              sum(self.bwd_iats),
                "Idle Max":                   0.0,
                "Fwd IAT Min":                safe_min(self.fwd_iats),
                "Bwd IAT Max":                safe_max(self.bwd_iats),
                "Bwd Header Length":          self.bwd_header_len,
                "Bwd IAT Min":                safe_min(self.bwd_iats),
                "Subflow Bwd Bytes":          bwd_bytes,
                "Active Max":                 0.0,
                "Active Mean":                0.0,
                "Active Min":                 0.0,
                "bytes_per_fwd_packet":       (fwd_bytes / total_fwd) if total_fwd else 0.0,
                "fwd_bwd_bytes_ratio":        (fwd_bytes / bwd_bytes) if bwd_bytes else float(fwd_bytes),
                "packet_length_cv":           (pkt_len_std / pkt_len_mean) if pkt_len_mean else 0.0,
                "ack_flag_ratio":             (self.ack_count / (total_fwd + total_bwd)) if (total_fwd + total_bwd) else 0.0,
                "win_size_ratio":             (safe_mean(self.fwd_winsize) / safe_mean(self.bwd_winsize)) if safe_mean(self.bwd_winsize) else 0.0,
                "ack_flag_squared":           self.ack_count ** 2,
                "header_length_ratio":        (self.fwd_header_len / self.bwd_header_len) if self.bwd_header_len else float(self.fwd_header_len),
                "subflow_density":            (total_fwd + total_bwd) / duration_s,
                "fwd_pkt_per_second":         fwd_pkts_s,
                "bytes_per_second_x_duration":flow_bytes_s * duration_s,
                "packet_size_range_ratio":    ((pkt_len_max - pkt_len_min) / pkt_len_mean) if pkt_len_mean else 0.0,
            }

    def meta(self) -> dict:
        with self.lock:
            top_dport = self.dst_ports.most_common(1)[0][0] if self.dst_ports else 0
            top_proto = self.protos.most_common(1)[0][0] if self.protos else 0
            return {
                "total_packets": len(self.fwd_lens) + len(self.bwd_lens),
                "victim_ips":    list(self.victim_ips),
                "top_dport":     top_dport,
                "top_proto":     {6: "TCP", 17: "UDP", 1: "ICMP"}.get(top_proto, str(top_proto)),
            }

# ─── VES posting ───────────────────────────────────────────────────────────

def build_ves_event(features: dict, meta: dict) -> dict:
    """Build VES 7.x measurement event với features trong additionalMeasurements."""
    now_us = int(time.time() * 1e6)
    return {
        "event": {
            "commonEventHeader": {
                "version":               "4.1",
                "vesEventListenerVersion": "7.2.1",
                "domain":                "measurement",
                "eventName":             "Mfvs_pad-onap_TrafficFlowFeatures",
                "eventId":               f"pad-{uuid.uuid4()}",
                "eventType":             "traffic_flow_features",
                "sequence":              0,
                "priority":              "Normal",
                "reportingEntityName":   REPORTING_ENTY,
                "sourceName":            SOURCE_NAME,
                "startEpochMicrosec":    now_us - int(WINDOW_S * 1e6),
                "lastEpochMicrosec":     now_us,
                "nfNamingCode":          "pad-onap",
                "nfVendorName":          "thesis2026",
            },
            "measurementFields": {
                "measurementFieldsVersion": "4.0",
                "measurementInterval":      WINDOW_S,
                "additionalFields":         {k: str(v) for k, v in features.items()},
                "additionalObjects": [
                    {"objectName": "meta", "objectInstances": [{"objectInstance": meta}]}
                ],
            },
        }
    }


def post_ves(payload: dict):
    try:
        r = requests.post(VES_URL, json=payload, timeout=4,
                          headers={"Content-Type": "application/json"},
                          verify=False)
        log.info("VES POST %s → HTTP %s | sample=%s",
                 VES_URL, r.status_code, r.text[:120])
    except Exception as e:
        log.warning("VES POST fail: %s", e)


# ─── Main loop ─────────────────────────────────────────────────────────────

def main():
    log.info("Collector starting — iface=%s window=%ss ves_url=%s",
             IFACE, WINDOW_S, VES_URL)

    state = {"agg": FlowAgg()}

    def on_pkt(pkt):
        state["agg"].add_packet(pkt)

    def flusher():
        while True:
            time.sleep(WINDOW_S)
            old = state["agg"]
            state["agg"] = FlowAgg()
            meta = old.meta()
            if meta["total_packets"] == 0:
                log.debug("window flush: 0 packets — skip")
                continue
            features = old.to_features()
            payload  = build_ves_event(features, meta)
            log.info("flush pkts=%d top=%s/%d → POST VES",
                     meta["total_packets"], meta["top_proto"], meta["top_dport"])
            post_ves(payload)

    threading.Thread(target=flusher, daemon=True).start()
    log.info("Sniffing %s — Ctrl-C to stop", IFACE)
    log.info("capture iface=%s pod_ip=%s filter=%r", IFACE, POD_IP, BPF_FILTER)
    sniff(iface=IFACE, prn=on_pkt, store=False, filter=BPF_FILTER)


if __name__ == "__main__":
    main()
