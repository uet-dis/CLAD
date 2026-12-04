# CLAD closed-loop pipeline

Implementation of the CLAD closed loop on ONAP: telemetry, AI detection, policy decision, CNF orchestration through
ONAP MultiCloud K8s, enforcement and feedback, plus the experiment harness used for the live evaluation (C1–C5).

```
victim sidecar collector (edge k3s) ──VES──▶ ONAP DCAE-VES ──▶ Strimzi Kafka ──▶ DCAE Analytics (XGBoost)
        ▲                                                                              │ ai.detections
        │ service SLO (client)                                                         ▼
  cnf-scrubber (iptables) ◀── ONAP MultiCloud K8s /v1/instance ◀── CLAD controller (Algorithm 1)
        └── enforcement ACK + ingress meter ─────────────────────────────▲
```

| Path | Content |
|---|---|
| `deploy/collector` | sidecar collector: 5 s windows, 42 flow features, VES events |
| `deploy/dcae-analytics` | DCAE Analytics microservice (loads the XGBoost detector, publishes `ai.detections`) |
| `deploy/policy-engine` | earlier rule-based policy microservice (class → tier) |
| `deploy/enforcer`, `deploy/helm/cnf-scrubber` | scrubber CNF 2.0.0: `clad-enforce` iptables enforcer, Helm chart onboarded in MultiCloud |
| `deploy/onap-cnf`, `deploy/onap-cnf-k3s` | manifests for the ONAP side (microk8s) and the edge cloud region (k3s) |
| `deploy/experiment` | legitimate client / service monitor used in the experiments |
| `src/backend` | FastAPI backend: Kafka subscribers, CLAD controller (`app/lib/controller.py`), MultiCloud and attack APIs |
| `src/frontend` | demo dashboard (static, served by nginx) |
| `experiments` | runner, analysis and the experiment description (`experiments/README.md`) |

Environment used in the paper: ONAP (DCAE-VES, Strimzi Kafka, MultiCloud K8s plugin) on microk8s and an edge
k3s cluster registered in MultiCloud as cloud region `k3s-builder-232`.
`docker compose up -d` starts the backend (port 8800) and the dashboard (port 4000);
copy `src/backend/.env.example` to `src/backend/.env` and place the edge kubeconfig under `src/backend/data/kubeconfigs/` first.
The detector artifacts (`xgb_day2_v11_*`) are not stored here.
