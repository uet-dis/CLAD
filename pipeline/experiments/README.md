# CLAD closed-loop experiments (C1–C5)

Matched live runs for the IJNM major revision (R2.2, R2.3, R3.2 and Figure 6 stage timings).

## Testbed

| Element | Where | Notes |
|---|---|---|
| Protected service | `victim` pod (nginx), ns `onap-cnf`, edge k3s (`builder`) | sidecar collector 1.1 sends 5 s VES windows (42 features) |
| Access-link capacity | tbf on the victim's host-side veth: 20 Mbit/s, 100 ms buffer | applied by `shape_victim.sh` at the start of every run |
| Attack | `attacker` pod, `hping3 --udp -s 389 -k -p 40000 -d 1200 --flood` (reflected-LDAP profile) | ~100–150 kpps offered at ingress |
| Legitimate client | `clad-client` pod: 50 req/s, 10 keep-alive HTTP/1.1 connections, 2 s timeout | per-request log + 5 s service windows pushed to the controller |
| Detector | DCAE Analytics, XGBoost v11 (unchanged) | ai.detections on ONAP Strimzi Kafka |
| Controller | `src/backend/app/lib/controller.py` (Algorithm 1) | backend container on the ONAP host |
| Mitigation CNF | `cnf-scrubber` 2.0.0 (`deploy/helm/cnf-scrubber`, image `clad/enforcer:1.0`), instantiated through ONAP MultiCloud K8s `/v1/instance` on cloud region `k3s-builder-232` | iptables chain `CLAD-SCRUB` at the top of FORWARD on the edge node, i.e. before the service bottleneck |

## Configurations

| ID | Controller profile |
|---|---|
| C1 | controller observes only, no mitigation |
| C2 | initial on-demand activation (same activation rule as C4), no later revisions; hard guards kept |
| C3 | feedback with one threshold (Γon = Γoff = 0.5), K = 1, dwell = cooldown = 0; hard guards kept |
| C4 | full controller, on-demand CNF |
| C5 | full controller, warm-standby CNF (instantiated and ready, meter mode, before the run) |

Full controller parameters (C4): α = 0.5, β = 0.25, Γon = 0.5, Γoff = 0.3, K_on = 2, K_off = 3, K_esc = 3,
dwell = 30 s, cooldown = 15 s (both from the last acknowledged change), release only if the CNF's ingress
meter < 50 pps, confidence guard for blackhole p ≥ 0.6, collateral guard availability ≥ 0.5.
Exact values per run are in `results/<run>/meta.json` (`controller_params`).

Signals per 5 s detection window: p = max non-BENIGN class probability, r = clip((pkts − 1000)/(6000 − 1000)),
v = fraction of legitimate requests in the latest service window that failed or exceeded 50 ms;
q = αp + βr + (1 − α − β)v. Action selection is a predefined priority rule (weakest action compatible with
the intent that passes the hard guards); there is no argmin over estimated costs.

## Workload (identical for every run, 420 s)

0–420 s client; 25–30 s benign flash crowd (short-lived connections); 60–210 s persistent attack;
210–330 s pulsed attack 4 × (15 s on / 15 s off); 330–420 s benign.

## Running

```
./run_all.sh                       # 3 rounds × C1..C5, interleaved
.venv/bin/python analyze.py        # writes summary/*.csv and summary/clad_live_service.pdf
```

## Metrics (see `analyze.py` docstring)

- ASR = 1 − Σ attack packets at the service (victim UDP NoPorts) / Σ attack packets at ingress (attacker eth0 tx),
  over executed attack intervals (+2 s). The 20 Mbit/s link itself discards excess attack traffic, so C1 has ASR > 0.
- Availability = legitimate requests returning HTTP 200 within 2 s / requests sent.
- Goodput = successful legitimate requests per second; GPR = goodput during attack / benign reference (5–25 s, 35–60 s).
- p95 over successful requests; undefined (NaN) when none completed.
- Per-request SLO: HTTP 200 within 50 ms. A 1 s bin violates the service objective if < 99 % of its requests meet it;
  T_SLO = number of violating seconds.
- N_sw = acknowledged policy changes; N_rev = changes restoring the policy in effect before the previous change
  within 60 s; emergency rollbacks reported separately.
- Stage timestamps (Figure 6): onset, first attack window seen by the controller, decision/request,
  MultiCloud POST/return, CNF ready, enforcement ACK (`summary/stages.csv`).

Clocks: runner, controller and counters use the ONAP host clock; client timestamps (edge node clock) are shifted
by the offset measured over SSH before and after each run (`meta.json`).
