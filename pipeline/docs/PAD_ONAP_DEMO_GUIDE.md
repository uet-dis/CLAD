# PAD-ONAP — Demo Guide

> **Mục đích:** Triển khai full closed-loop AI-driven DDoS defense trên ONAP Paris microk8s, demo end-to-end từ traffic thật đến CNF mitigation tự động.
>
> **Kiến trúc:** Theo ONAP canonical (DCAE-VES → DMaaP/Kafka → DCAE Analytics → MultiCloud K8s → CNF), model XGBoost của Mạnh đặt trong DCAE Analytics microservice.

---

## 1. Tổng quan kiến trúc

```
┌──────────────────────────────────────────────────────────────────────────┐
│  ns: onap-cnf (microk8s, worker1+worker2)                                │
│                                                                          │
│  ┌──────────┐ hping3  ┌───────────────────────┐                          │
│  │ attacker │────────▶│ victim (nginx)        │                          │
│  │   pod    │ traffic │  + sidecar collector  │                          │
│  └──────────┘         │  (scapy capture eth0, │                          │
│                       │   5s window, 42 feat) │                          │
│                       └──────────┬────────────┘                          │
│                                  │ POST VES                              │
│                                  ▼                                       │
└──────────────────────────────────┼───────────────────────────────────────┘
                                   │
┌──────────────────────────────────┼───────────────────────────────────────┐
│  ns: onap (DO NOT TOUCH)         ▼                                       │
│  ┌────────────────────┐    ┌──────────────────┐                          │
│  │ DCAE-VES Collector │───▶│ Strimzi Kafka    │                          │
│  │  :8080 internal    │    │ 3 broker, SCRAM- │                          │
│  │  :30417 NodePort   │    │ SHA-512 auth     │                          │
│  └────────────────────┘    │ topic:           │                          │
│                            │ unauthenticated. │                          │
│                            │ VES_MEASUREMENT_ │                          │
│                            │ OUTPUT           │                          │
│                            └────────┬─────────┘                          │
└─────────────────────────────────────┼────────────────────────────────────┘
                                      │ SCRAM-SHA-512 subscribe
                                      ▼
┌──────────────────────────────────────────────────────────────────────────┐
│  ns: onap-cnf                                                            │
│  ┌─────────────────────────────────────────────────────┐                 │
│  │ DCAE Analytics microservice (pad-onap/dcae-analytics) │                 │
│  │  - load XGB v11 (Mạnh's model, 8 class, 42 feat)    │                 │
│  │  - predict per VES event                            │                 │
│  │  - publish topic ai.detections                      │                 │
│  └─────────────────────┬───────────────────────────────┘                 │
└────────────────────────┼─────────────────────────────────────────────────┘
                         │ Strimzi Kafka Bridge HTTP poll
                         ▼
┌──────────────────────────────────────────────────────────────────────────┐
│  ONAP-Tools backend (docker-compose, port 8800)                          │
│  ┌─────────────────────┐    ┌──────────────────────┐                     │
│  │ AISubscriber thread │───▶│ Dispatcher thread    │                     │
│  │  Kafka Bridge poll  │    │  if tier>=3:         │                     │
│  │  ring buffer 256    │    │   helm upgrade --    │                     │
│  └─────────────────────┘    │   install cnf-...    │                     │
│                             │  cooldown 60s        │                     │
│                             └──────────┬───────────┘                     │
└────────────────────────────────────────┼─────────────────────────────────┘
                                         │ helm install
                                         ▼
┌──────────────────────────────────────────────────────────────────────────┐
│  ns: onap-cnf                                                            │
│  ┌───────────────────────┐  ┌────────────────────────┐                   │
│  │ cnf-scrubber pod      │  │ cnf-blackhole pod      │                   │
│  │ (tier 3 MITIGATE)     │  │ (tier 4 ISOLATE)       │                   │
│  └───────────────────────┘  └────────────────────────┘                   │
└──────────────────────────────────────────────────────────────────────────┘
```

**Mapping AI class → CNF profile:**

| Predicted class                         | Tier | CNF profile     | Action      |
|-----------------------------------------|------|-----------------|-------------|
| BENIGN                                  | 0    | —               | MONITOR     |
| LDAP, MSSQL, NetBIOS, Portmap, UDP, Syn | 3    | `cnf-scrubber`  | MITIGATE    |
| UDPLag                                  | 4    | `cnf-blackhole` | ISOLATE     |

---

## 2. Pre-flight checklist

Trước khi demo, verify các thành phần đã ready:

```bash
# 1. ONAP core (microk8s) — DCAE-VES, Kafka, Policy/SO/MultiCloud
microk8s.kubectl -n onap get pods | grep -iE 'dcae-ves|strimzi-onap-strimzi-broker|policy-pap|multicloud|kafka-bridge' | head -10

# 2. PAD-ONAP layer (ns onap-cnf)
microk8s.kubectl -n onap-cnf get pods
# Expect: attacker, victim (2/2), dcae-analytics-pad — all Running

# 3. ONAP-Tools docker-compose
cd /home/dis/deploy/ONAP-Tools && docker compose ps
# Expect: backend, frontend, legacy, redis — all Running

# 4. Strimzi KafkaUser pad-onap-dcae-ku — READY
microk8s.kubectl -n onap get kafkauser pad-onap-dcae-ku
microk8s.kubectl -n onap get kafkatopic ai.detections

# 5. MultiCloud RB definitions onboarded
curl -s http://10.10.6.231:30498/v1/rb/definition | python3 -c "
import sys,json
[print(f\"  {x['rb-name']}/{x['rb-version']}\") for x in json.load(sys.stdin) if 'pad-onap' in str(x.get('labels',{})) or x['rb-name'].startswith('cnf-')]
"
```

Expected output (cuối):
```
  cnf-scrubber/1.1.0
  cnf-blackhole/1.0.0
```

---

## 3. URLs để mở

| Service                | URL                                       | Note                       |
|------------------------|-------------------------------------------|----------------------------|
| **ONAP-Tools UI**       | http://localhost:3300                     | (hoặc http://10.10.6.231:3300) |
| Backend Swagger        | http://localhost:8800/docs                | Test endpoint trực tiếp    |
| Backend ML info        | http://localhost:8800/api/ml/model-info   | Model schema               |
| Subscriber info        | http://localhost:8800/api/ml/subscriber/info | Kafka consumer state    |
| Dispatcher info        | http://localhost:8800/api/closed-loop/dispatcher/info | |
| Timeline JSON          | http://localhost:8800/api/closed-loop/timeline | |
| CNF instances JSON     | http://localhost:8800/api/closed-loop/cnf/instances | |
| Legacy web (server.js) | http://localhost:8088                     | ONAP cũ                    |

Trong UI ONAP-Tools, phase **🛡️ DDoS Defense** chứa 4 tab demo:

1. **📊 Model** — XGB v11 schema, 42 feature list, class→CNF mapping
2. **🔴 Live Predict** — realtime prediction từ Kafka `ai.detections`, refresh 2s
3. **💥 Attack Ctrl** — 3 nút launch (SYN/UDP/HTTP flood), spawn K8s Job
4. **⏱️ Closed-Loop** — Timeline events + Active CNF pods + Dispatcher status

---

## 4. Kịch bản demo (5 phút)

### 4.1 Mở dashboard
- Truy cập **http://localhost:3300** → sidebar chọn **🛡️ DDoS Defense**

### 4.2 Tab "Model" — verify model loaded
- Phía trên: `LOADED` badge, model_version `xgb_day2_v11`, 42 features, 8 classes
- Class→CNF mapping table (Syn/UDP/... → T3 cnf-scrubber, UDPLag → T4 cnf-blackhole)

### 4.3 Tab "Attack Ctrl" — bắn SYN flood
- Set Duration: **15 (s)**
- Bấm **🔥 Launch 15s** trên thẻ **SYN Flood**
- Toast: `Launched syn_flood (job atk-syn-flood-XXX, 15s)`

### 4.4 Tab "Live Predict" — quan sát prediction realtime
- Trong 5-15 giây sau attack launch, prediction stream xuất hiện:
  ```
  Syn  conf=0.29  TIER 3  MITIGATE
  → trigger CNF: cnf-scrubber
  [bar chart 8 class probability]
  ```
- Predict ms ~35-50ms (Track A spec)

### 4.5 Tab "Closed-Loop" — quan sát end-to-end
- Section **Dispatcher status**: `Running ✅`, `Dispatched: 1`, `cnf-scrubber: 50s` cooldown
- Section **Active CNF instances**:
  ```
  ● cnf-scrubber-XXX-YYY  Running  worker1  Syn  T3
  ```
- Section **Timeline** (refresh 2s):
  ```
  🤖 ai_event       Syn T3 → cnf-scrubber   conf=0.291
  🚀 helm_install   Syn T3 → cnf-scrubber   OK in 11000ms — release=cnf-scrubber
  ⏸ dispatch_skip  UDP T3                  cooldown — 39s remaining
  ```

### 4.6 Cleanup
- Bấm **Uninstall** trên CNF card → toast `Uninstalled cnf-scrubber`
- Hoặc dùng CLI:
  ```bash
  microk8s.helm uninstall cnf-scrubber -n onap-cnf
  ```

---

## 5. CLI commands cho video demo

### 5.1 Bắn attack từ terminal (alternative to UI)

```bash
# SYN flood 12s
microk8s.kubectl -n onap-cnf exec deploy/attacker -- \
  sh -c 'timeout 12 hping3 --syn -p 80 --flood victim-svc'

# UDP flood
microk8s.kubectl -n onap-cnf exec deploy/attacker -- \
  sh -c 'timeout 10 hping3 --udp -p 53 --flood victim-svc'
```

### 5.2 Theo dõi pipeline ở từng layer

```bash
# Layer 1 — Sidecar collector trên victim
microk8s.kubectl -n onap-cnf logs deploy/victim -c collector -f

# Layer 2 — DCAE Analytics microservice
microk8s.kubectl -n onap-cnf logs deploy/dcae-analytics-pad -f | grep predict

# Layer 3 — Backend dispatcher
docker logs -f onap-tools-backend 2>&1 | grep -E 'dispatcher|helm install'

# Layer 4 — CNF pods sinh ra
watch -n 1 "microk8s.kubectl -n onap-cnf get pods -l pad-onap/cnf"
```

### 5.3 Inspect data flow chi tiết

```bash
# (a) VES event đến DCAE-VES OK?
curl -s http://10.10.6.231:30417/eventListener/v7 -X POST \
  -H 'Content-Type: application/json' -d '{}' -w "%{http_code}\n"
# Expect: 400 (schema fail) — chứng tỏ collector reachable

# (b) Kafka topic ai.detections có events không?
microk8s.kubectl -n onap run kf --image=apache/kafka:3.7.0 --rm -i --restart=Never -- \
  /opt/kafka/bin/kafka-console-consumer.sh \
    --bootstrap-server onap-strimzi-kafka-bootstrap:9092 \
    --consumer.config /tmp/consumer.properties \
    --topic ai.detections --from-beginning --max-messages 3

# (c) Backend ring buffer state
curl -s http://localhost:8800/api/ml/subscriber/info | python3 -m json.tool

# (d) Helm releases
microk8s.helm list -n onap-cnf
```

---

## 6. Components — code locations

### 6.1 Code source

| Component                | Path                                                                |
|--------------------------|---------------------------------------------------------------------|
| Sidecar collector        | [k8s/collector/collector.py](../k8s/collector/collector.py)        |
| DCAE Analytics μservice  | [k8s/dcae-analytics/dcae_analytics.py](../k8s/dcae-analytics/dcae_analytics.py) |
| Backend ML engine        | [backend/app/lib/ml_engine.py](../backend/app/lib/ml_engine.py)    |
| Backend AI subscriber    | [backend/app/lib/ai_subscriber.py](../backend/app/lib/ai_subscriber.py) |
| Backend Dispatcher       | [backend/app/lib/dispatcher.py](../backend/app/lib/dispatcher.py)  |
| ML routes                | [backend/app/routes/ml.py](../backend/app/routes/ml.py)            |
| Closed-loop routes       | [backend/app/routes/closed_loop.py](../backend/app/routes/closed_loop.py) |
| Attack control routes    | [backend/app/routes/attack.py](../backend/app/routes/attack.py)    |
| React DDoS panel         | [app/src/components/DDoSDefensePanel.tsx](../app/src/components/DDoSDefensePanel.tsx) |

### 6.2 K8s manifests

| File                                                                | Mục đích                                    |
|---------------------------------------------------------------------|---------------------------------------------|
| [k8s/onap-cnf/00-namespace.yaml](../k8s/onap-cnf/00-namespace.yaml) | namespace onap-cnf                          |
| [k8s/onap-cnf/10-victim.yaml](../k8s/onap-cnf/10-victim.yaml)       | victim pod nginx + sidecar collector + Svc  |
| [k8s/onap-cnf/20-attacker.yaml](../k8s/onap-cnf/20-attacker.yaml)   | attacker pod hping3                         |
| [k8s/onap-cnf/40-kafka-user-topic.yaml](../k8s/onap-cnf/40-kafka-user-topic.yaml) | Strimzi KafkaUser + Topic ai.detections |
| [k8s/onap-cnf/50-dcae-analytics.yaml](../k8s/onap-cnf/50-dcae-analytics.yaml) | DCAE Analytics microservice Deployment |
| [k8s/helm/cnf-scrubber/](../k8s/helm/cnf-scrubber/)                | Helm chart Tier 3 mitigation                |
| [k8s/helm/cnf-blackhole/](../k8s/helm/cnf-blackhole/)              | Helm chart Tier 4 isolation                 |

### 6.3 Model artifacts (XGB v11 — Mạnh's)

```
/home/dis/deploy/manh/xgb11_models/
├── xgb_day2_v11_model.ubj         # 28 MB — XGBoost booster
├── xgb_day2_v11_features.pkl      # 42 feature names
└── xgb_day2_v11_le.pkl            # sklearn LabelEncoder (8 class)
```

Backend mount read-only: `/home/dis/deploy/manh/xgb11_models → /app/manh_models`.
DCAE Analytics image bake model vào layer: `COPY manh_models/ /app/manh_models/`.

---

## 7. Re-deploy from scratch

Nếu cluster reset, tái thiết lập theo thứ tự:

```bash
cd /home/dis/deploy/ONAP-Tools

# 1. ONAP-Tools docker-compose stack
docker compose up -d --build
# Verify: http://localhost:8800/api/health → 200

# 2. Build VNF images + push local registry
cd /home/dis/deploy/thesis2026/docker/vnf-scrubber
docker build -t localhost:32000/pad-onap/vnf-scrubber:1.0 . && docker push $_
cd /home/dis/deploy/thesis2026/docker/vnf-blackhole
docker build -t localhost:32000/pad-onap/vnf-blackhole:1.0 . && docker push $_

# 3. Build collector + DCAE Analytics images
cd /home/dis/deploy/ONAP-Tools/k8s/collector
docker build -t localhost:32000/pad-onap/collector:1.0 . && docker push $_
cd /home/dis/deploy/ONAP-Tools/k8s/dcae-analytics
cp -r /home/dis/deploy/manh/xgb11_models manh_models
docker build -t localhost:32000/pad-onap/dcae-analytics:1.4 . && docker push $_

# 4. Apply manifests
cd /home/dis/deploy/ONAP-Tools
microk8s.kubectl apply -f k8s/onap-cnf/00-namespace.yaml
microk8s.kubectl apply -f k8s/onap-cnf/40-kafka-user-topic.yaml
sleep 10  # đợi Strimzi reconcile KafkaUser secret
# Clone secret cross-ns
microk8s.kubectl -n onap get secret pad-onap-dcae-ku -o json | python3 -c "
import json, sys
s = json.load(sys.stdin)
s['metadata'] = {'name': s['metadata']['name'], 'namespace': 'onap-cnf'}
print(json.dumps(s))
" | microk8s.kubectl apply -f -

microk8s.kubectl apply -f k8s/onap-cnf/10-victim.yaml
microk8s.kubectl apply -f k8s/onap-cnf/20-attacker.yaml
microk8s.kubectl apply -f k8s/onap-cnf/50-dcae-analytics.yaml

# 5. Onboard 2 Helm chart vào MultiCloud
cd /home/dis/deploy/ONAP-Tools/k8s/helm
tar czf /tmp/cnf-scrubber.tar.gz cnf-scrubber/
tar czf /tmp/cnf-blackhole.tar.gz cnf-blackhole/

curl -X POST http://10.10.6.231:30498/v1/rb/definition \
  -d '{"rb-name":"cnf-scrubber","rb-version":"1.1.0","chart-name":"cnf-scrubber","description":"PAD scrubber"}'
curl -X POST http://10.10.6.231:30498/v1/rb/definition/cnf-scrubber/1.1.0/content \
  --data-binary @/tmp/cnf-scrubber.tar.gz
curl -X POST http://10.10.6.231:30498/v1/rb/definition/cnf-scrubber/1.1.0/profile \
  -d '{"profile-name":"default","release-name":"cnf-scrubber","namespace":"onap-cnf","kubernetes-version":"1.32.0"}'
# (lặp lại cho cnf-blackhole)
```

---

## 8. Troubleshooting

### 8.1 DCAE Analytics không subscribe được Kafka

```bash
microk8s.kubectl -n onap-cnf logs deploy/dcae-analytics-pad --tail=30
```
- **NoBrokersAvailable**: thiếu `api_version=(3,7,0)` trong KafkaConsumer — đã fix v1.2
- **InvalidPickleError**: pkl encoded với joblib, không phải pickle thuần — đã fix
- **AuthenticationException**: secret `pad-onap-dcae-ku` chưa clone sang ns onap-cnf

### 8.2 Backend Subscriber `n_received: 0`

```bash
curl -s http://localhost:8800/api/ml/subscriber/info
```
- **status: error / DNS resolution fail**: backend container không có K8s DNS → check `KAFKA_BRIDGE_URL` env trong docker-compose.yml, phải dùng ClusterIP `10.152.183.114:8080` (verify với `microk8s.kubectl -n onap get svc onap-strimzi-kafka-bridge-service`)
- **last_error: HTTP 406 'Unrecognized token'**: corrupt offset từ msg cũ → đổi `AI_CONSUMER_GROUP` env sang giá trị mới (vd `pad-onap-backend-v3`) → restart backend

### 8.3 Model luôn predict BENIGN

- Attack quá ngắn so với 5s window collector → dùng `--flood` mode + duration >= 10s
- Window có nhiều benign DNS/health traffic lẫn vào → bắn rate cao (vài chục ngàn pkt/s) để dominate

### 8.4 helm install fail trong dispatcher

```bash
docker logs onap-tools-backend 2>&1 | grep helm
```
- **Error: chart not found**: kiểm tra mount `/app/helm` trong docker-compose.yml
- **kubeconfig invalid**: kiểm tra mount `~/.kube/config`, microk8s phải có context name `microk8s`
- **Pod ImagePullBackOff**: kiểm tra `localhost:32000/pad-onap/vnf-scrubber:1.0` đã push lên registry chưa

### 8.5 Restart full stack

```bash
# Nếu cần reset cleanly
cd /home/dis/deploy/ONAP-Tools && docker compose down && docker compose up -d
microk8s.kubectl -n onap-cnf rollout restart deploy/dcae-analytics-pad
microk8s.kubectl -n onap-cnf rollout restart deploy/victim
```

---

## 9. Variants — instantiation path

Hiện tại dispatcher chạy `helm install` thẳng (bypass ONAP SO). Có thể chuyển sang **full ONAP canonical path**:

```
Backend Dispatcher
  → POST ONAP Policy decision request
    → Policy PAP/PDP rule eval (closed-loop template)
      → POST ONAP SO /serviceInstantiation
        → SO macro flow + A&AI service-instance
          → MultiCloud K8s /v1/instance
            → helm install vào cloud-region target
```

Trade-off: thêm 3-4 layer call, latency +500ms. Demo hiện đi shortcut để < 200ms từ predict → CNF Running.

Để switch, sửa [backend/app/lib/dispatcher.py:_helm_install](../backend/app/lib/dispatcher.py) thành POST `http://10.10.6.231:30498/v1/instance` (MultiCloud API), thay vì `helm` subprocess.

---

## 10. Liên quan

- **Memory note canonical**: [project_pad_onap_canonical.md](../../.claude/projects/-home-dis-deploy/memory/project_pad_onap_canonical.md)
- **ONAP Paris system analysis**: [ONAP_Paris_System_Analysis.md](./ONAP_Paris_System_Analysis.md)
- **Thesis2026 source**: `/home/dis/deploy/thesis2026/` (VNF Dockerfiles, Pipeline.md scenario S0-S6)
- **Mạnh's model**: `/home/dis/deploy/manh/xgb11_models/`
