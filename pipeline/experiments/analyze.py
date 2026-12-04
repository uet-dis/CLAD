#!/usr/bin/env python3
"""
CLAD experiment analysis. Reads results/<run_id>/ raw files and writes:

  results/<run_id>/timeseries_1s.csv   per-second service and traffic series
  results/<run_id>/transitions.csv     acknowledged policy changes
  summary/runs.csv                     one row per run (all metrics below)
  summary/by_config.csv                mean, sd and n per configuration
  summary/stages.csv                   closed-loop stage timestamps per run (Figure 6 source)
  summary/clad_live_service.pdf        goodput and p95 after attack onset, C4 vs C5 (Figure 7)

Definitions (times on the runner clock; client timestamps shifted by the measured builder offset):
  attack interval   executed hping3 interval; counters integrated over [start, end + 2 s]
  ASR               1 - sum(victim UDP NoPorts delta) / sum(attacker tx delta) over attack intervals
  availability      legitimate requests that returned HTTP 200 within the 2 s timeout / requests sent
  goodput           successful legitimate requests per second (req/s)
  GPR               goodput during attack intervals / goodput in the benign reference window
  p95               95th percentile latency of successful requests; undefined if none completed
  SLO               per request: HTTP 200 within 50 ms. A 1 s bin violates the service objective if
                    fewer than 99 % of its requests meet the per-request SLO.
  T_SLO             seconds of violating bins (whole run, and from first onset to run end)
  N_sw              acknowledged policy changes; N_rev: changes that restore the policy in effect
                    before the immediately preceding change within 60 s (emergency rollbacks separate)
"""
import glob
import json
import math
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(ROOT, "results")
SUM = os.path.join(ROOT, "summary")
SLO_MS, TIMEOUT_S, BIN_OK = 50.0, 2.0, 0.99
REF_WINDOWS = [(5, 25), (35, 60)]      # benign-only reference (excludes the flash crowd at 25-30 s)
REV_WINDOW_S = 60.0


def p95(x):
    x = np.asarray(x, dtype=float)
    x = x[~np.isnan(x)]
    return float(np.percentile(x, 95, method="higher")) if len(x) else float("nan")


def load_run(d):
    meta = json.load(open(os.path.join(d, "meta.json")))
    t0 = meta["t0_local"]
    off = np.mean([meta["builder_minus_local_s"]["before"], meta["builder_minus_local_s"]["after"]])
    req = pd.read_csv(os.path.join(d, "client_requests.csv"))
    req["t"] = req["send_ts_builder"] - off - t0
    req = req[(req.t >= 0) & (req.t < meta["duration_s"])].copy()
    req["ok"] = req.outcome.eq("ok")
    req["slo"] = req.ok & (req.latency_ms <= SLO_MS)
    cnt = pd.read_csv(os.path.join(d, "counters.csv"))
    cnt["t"] = cnt.ts_local - t0
    ctl = [json.loads(l) for l in open(os.path.join(d, "controller.jsonl"))]
    for c in ctl:
        c["t"] = c["ts"] - t0
    attacks = [(e["start"] - t0, e["end"] - t0) for e in meta["schedule_executed"] if e["kind"] == "attack"]
    flash = [(e["start"] - t0, e["end"] - t0) for e in meta["schedule_executed"] if e["kind"] == "flash_crowd"]
    return meta, req, cnt, ctl, sorted(attacks), flash


def counter_at(cnt, series, t):
    s = cnt[cnt.series == series].sort_values("t")
    return float(np.interp(t, s.t.values, s.value.values))


def in_any(t, intervals, tail=0.0):
    return any(a <= t < b + tail for a, b in intervals)


def analyze_run(d):
    meta, req, cnt, ctl, attacks, flash = load_run(d)
    T = meta["duration_s"]
    acks = [c for c in ctl if c["kind"] == "ack"]

    # ── per-second series ────────────────────────────────────────────────────
    rows = []
    for b in range(T):
        r = req[(req.t >= b) & (req.t < b + 1)]
        n = len(r)
        ing = counter_at(cnt, "attacker_tx_pkts", b + 1) - counter_at(cnt, "attacker_tx_pkts", b)
        svc = counter_at(cnt, "victim_udp_noports", b + 1) - counter_at(cnt, "victim_udp_noports", b)
        action = "none"
        for a in acks:
            if a["t"] <= b + 1:
                action = a["action"]
        slo_frac = r.slo.mean() if n else float("nan")
        rows.append({"t_s": b, "offered": n, "ok": int(r.ok.sum()),
                     "timeouts": int(r.outcome.eq("timeout").sum()),
                     "errors": int((~r.ok & ~r.outcome.eq("timeout")).sum()),
                     "availability": r.ok.mean() if n else float("nan"),
                     "goodput_rps": int(r.ok.sum()),
                     "p95_ms": p95(r.latency_ms[r.ok]),
                     "slo_met_frac": slo_frac,
                     "slo_violated": bool(n and slo_frac < BIN_OK),
                     "attack_ingress_pps": max(0.0, ing), "attack_service_pps": max(0.0, svc),
                     "attack_on": in_any(b + 0.5, attacks), "flash_crowd": in_any(b + 0.5, flash),
                     "policy_in_effect": action})
    ts = pd.DataFrame(rows)
    ts.to_csv(os.path.join(d, "timeseries_1s.csv"), index=False)

    # ── transitions ──────────────────────────────────────────────────────────
    tr = pd.DataFrame([{"t_ack_s": a["t"], "t_request_s": a["t_request"] - meta["t0_local"],
                        "intent": a["intent"], "from": a["prev"], "to": a["action"], "rev": a["rev"]}
                       for a in acks])
    tr.to_csv(os.path.join(d, "transitions.csv"), index=False)
    n_sw = len(acks)
    emergency = sum(1 for a in acks if a["intent"] == "rollback")
    n_rev = 0
    for i in range(1, len(acks)):
        if acks[i]["intent"] != "rollback" and acks[i]["action"] == acks[i - 1]["prev"] \
                and acks[i]["t"] - acks[i - 1]["t"] <= REV_WINDOW_S:
            n_rev += 1

    # ── service and suppression metrics ──────────────────────────────────────
    onset = attacks[0][0]
    ing_tot = sum(counter_at(cnt, "attacker_tx_pkts", b + 2) - counter_at(cnt, "attacker_tx_pkts", a) for a, b in attacks)
    svc_tot = sum(counter_at(cnt, "victim_udp_noports", b + 2) - counter_at(cnt, "victim_udp_noports", a) for a, b in attacks)
    atk_req = req[[in_any(t, attacks) for t in req.t]]
    ref_req = req[[in_any(t, REF_WINDOWS) for t in req.t]]
    ref_dur = sum(b - a for a, b in REF_WINDOWS)
    atk_dur = sum(b - a for a, b in attacks)
    gp_ref = ref_req.ok.sum() / ref_dur
    gp_atk = atk_req.ok.sum() / atk_dur
    first60 = req[(req.t >= onset) & (req.t < onset + 60)]
    ts60 = ts[(ts.t_s >= math.floor(onset)) & (ts.t_s < math.floor(onset) + 60)]
    drop_acks = [a for a in acks if a["action"] in ("drop", "blackhole") and a["t"] >= onset - 1]
    false_act = [a for a in acks if a["action"] in ("drop", "blackhole") and a["t"] < onset]

    s = {"run_id": meta["run_id"], "config": meta["profile"], "run_index": meta["run_index"],
         "attack_ingress_pkts": round(ing_tot), "attack_service_pkts": round(svc_tot),
         "ASR": 1 - svc_tot / ing_tot if ing_tot > 0 else float("nan"),
         "availability_attack": atk_req.ok.mean(), "availability_run": req.ok.mean(),
         "goodput_ref_rps": gp_ref, "goodput_attack_rps": gp_atk,
         "GPR": gp_atk / gp_ref if gp_ref > 0 else float("nan"),
         "p95_ref_ms": p95(ref_req.latency_ms[ref_req.ok]), "p95_attack_ms": p95(atk_req.latency_ms[atk_req.ok]),
         "T_SLO_run_s": int(ts.slo_violated.sum()), "T_SLO_after_onset_s": int(ts[ts.t_s >= onset].slo_violated.sum()),
         "first60_goodput_rps": first60.ok.sum() / 60.0, "first60_availability": first60.ok.mean(),
         "first60_p95_ms": p95(first60.latency_ms[first60.ok]),
         "first60_slo_violated_s": int(ts60.slo_violated.sum()),
         "t_enforce_ack_after_onset_s": (drop_acks[0]["t"] - onset) if drop_acks else float("nan"),
         "false_activations_before_onset": len(false_act),
         "N_sw": n_sw, "N_rev": n_rev, "N_emergency": emergency,
         "requests_total": len(req), "requests_ok": int(req.ok.sum())}

    # ── closed-loop stage timestamps (first activation after onset) ─────────
    st = {"run_id": meta["run_id"], "config": meta["profile"], "onset_s": onset}
    wins = [c for c in ctl if c["kind"] == "window" and c["t"] >= onset]
    first_det = next((c for c in wins if c.get("p", 0) >= 0.5 or c.get("q", 0) >= meta["controller_params"]["gamma_on"]), None)
    req_ev = next((c for c in ctl if c["kind"] == "request" and c["t"] >= onset), None)
    mc = next((c for c in ctl if c["kind"] == "mc_instance" and c["t"] >= onset), None)
    ready = next((c for c in ctl if c["kind"] == "cnf_ready" and c["t"] >= onset), None)
    ack = drop_acks[0] if drop_acks else None
    if first_det:
        st["first_attack_window_seen_s"] = first_det["t_seen"] - meta["t0_local"]
        st["first_attack_window_det_ts"] = first_det.get("det_ts")
    if req_ev:
        st["decision_request_s"] = req_ev["t"]
    if mc:
        st["mc_post_s"] = mc["t_post"] - meta["t0_local"]
        st["mc_return_s"] = mc["t_done"] - meta["t0_local"]
    if ready:
        st["cnf_ready_s"] = ready["t"]
    if ack:
        st["enforcement_ack_s"] = ack["t"]
    return s, st, ts, meta


def main():
    os.makedirs(SUM, exist_ok=True)
    runs, stages, series = [], [], {}
    for d in sorted(glob.glob(os.path.join(RES, "*"))):
        if not os.path.exists(os.path.join(d, "controller.jsonl")) or os.path.basename(d).split("_r")[1].startswith("0_"):
            continue          # skip pilot runs (index 0) and incomplete runs
        try:
            s, st, ts, meta = analyze_run(d)
        except Exception as e:
            print(f"skip {d}: {e}", file=sys.stderr)
            continue
        runs.append(s); stages.append(st)
        series.setdefault(meta["profile"], []).append((ts, st["onset_s"], st.get("enforcement_ack_s")))
    if not runs:
        print("no runs"); return
    R = pd.DataFrame(runs)
    R.to_csv(os.path.join(SUM, "runs.csv"), index=False)
    pd.DataFrame(stages).to_csv(os.path.join(SUM, "stages.csv"), index=False)
    num = R.drop(columns=["run_id", "run_index"]).groupby("config")
    agg = num.agg(["mean", "std", "count"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg.to_csv(os.path.join(SUM, "by_config.csv"))
    print(R.to_string())

    # ── Figure 7: C4 vs C5 after onset ───────────────────────────────────────
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "serif", "font.size": 9})
    fig, ax = plt.subplots(1, 2, figsize=(7.2, 2.6))
    colors = {"C4": "#0072B2", "C5": "#D55E00"}
    labels = {"C4": "C4 on-demand CNF", "C5": "C5 warm-standby CNF"}
    for cfg in ("C4", "C5"):
        for i, (ts, onset, ack) in enumerate(series.get(cfg, [])):
            x = ts.t_s - math.floor(onset)
            m = (x >= -20) & (x <= 90)
            kw = dict(color=colors[cfg], lw=1.0, alpha=0.85, label=labels[cfg] if i == 0 else None)
            ax[0].plot(x[m], ts.goodput_rps[m], **kw)
            ax[1].plot(x[m], ts.p95_ms[m], **kw)
            if ack is not None:
                for a in ax:
                    a.axvline(ack - onset, color=colors[cfg], ls=":", lw=0.8)
    for a in ax:
        a.axvline(0, color="k", lw=0.8)
        a.axvspan(0, 60, color="0.92", zorder=0)
        a.set_xlabel("Time since attack onset (s)")
    ax[0].set_ylabel("Legitimate goodput (req/s)")
    ax[1].set_ylabel("p95 latency (ms)")
    ax[1].set_yscale("log")
    ax[1].axhline(SLO_MS, color="0.3", ls="--", lw=0.8, label="SLO 50 ms")
    ax[0].legend(loc="lower right", fontsize=7, frameon=False)
    ax[1].legend(loc="upper right", fontsize=7, frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(SUM, "clad_live_service.pdf"))
    print("figure ->", os.path.join(SUM, "clad_live_service.pdf"))


if __name__ == "__main__":
    main()
