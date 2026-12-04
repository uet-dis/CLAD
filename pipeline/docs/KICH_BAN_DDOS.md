# Kịch bản phòng chống tấn công DDoS bằng vòng lặp khép kín AI trên hạ tầng ONAP/Kubernetes

> Tài liệu mô tả chi tiết kịch bản (use case) thực nghiệm của hệ thống phòng chống tấn công từ chối dịch vụ phân tán (DDoS — Distributed Denial of Service) sử dụng kiến trúc **ONAP closed-loop** vận hành trên môi trường **Kubernetes** đa cụm, với mô hình học máy XGBoost làm thành phần phát hiện, được dùng làm chương thực nghiệm trong luận văn.

---

## 1. Tóm tắt

Hệ thống xây dựng một **vòng lặp điều khiển khép kín (closed-loop control)** tự động phát hiện và giảm thiểu tấn công DDoS, gồm bốn lớp chức năng theo đặc tả ONAP Honolulu+:

1. **Lớp hạ tầng (Infrastructure)** — pod tấn công, pod dịch vụ nạn nhân, các Containerised Network Function (CNF) giảm thiểu, triển khai trên cụm Kubernetes biên (k3s-builder).
2. **Lớp điều khiển (Controller)** — DCAE-VES Collector tiếp nhận viễn trắc, Strimzi Kafka làm trục sự kiện (DMaaP), plugin MultiCloud K8s điều phối triển khai.
3. **Lớp trí tuệ (Intelligence)** — microservice DCAE Analytics chạy mô hình XGBoost (v11, 8 lớp, tập dữ liệu CICDDoS2019).
4. **Lớp ứng dụng (Application)** — microservice Policy Engine (theo phong cách APEX) ra quyết định cấp độ, Dispatcher điều phối triển khai CNF qua API canonical `POST /v1/instance` của MultiCloud K8s plugin.

Toàn bộ luồng từ lúc lưu lượng tấn công xuất hiện đến khi CNF giảm thiểu được kích hoạt diễn ra trong khoảng **15–25 giây**, đáp ứng yêu cầu của vòng lặp khép kín tự trị.

---

## 2. Mục tiêu kịch bản

- **(MT-1)** Chứng minh hệ thống ONAP có thể được triển khai và vận hành trên môi trường Kubernetes ảo hoá để bảo vệ hạ tầng mạng khỏi tấn công DDoS theo thời gian thực.
- **(MT-2)** Tách bạch **mặt phẳng điều khiển (control plane)** khỏi **mặt phẳng dữ liệu (data plane)** đúng theo nguyên tắc microservice của ONAP, sử dụng plugin MultiCloud K8s làm cầu nối liên cụm.
- **(MT-3)** Sử dụng mô hình học máy XGBoost trong vai trò microservice DCAE Analytics để phân loại 8 lớp tấn công theo tập dữ liệu CICDDoS2019.
- **(MT-4)** Đo lường độ trễ tổng thể (end-to-end latency) từ lúc phát hiện tấn công đến lúc CNF giảm thiểu sẵn sàng (`Pod Running`), đánh giá tính khả thi của vòng lặp khép kín AI-driven trong ngữ cảnh thực tế.
- **(MT-5)** Cung cấp giao diện trình diễn (demo UI) trực quan, hỗ trợ trình bày kết quả thực nghiệm trong báo cáo và bảo vệ luận văn.

---

## 3. Kiến trúc hệ thống

### 3.1 Sơ đồ tổng thể

```
                  ┌────────────────────────────────────────────────────────────┐
                  │  MẶT PHẲNG ĐIỀU KHIỂN  (control plane)                     │
                  │  Cụm microk8s ONAP  —  10.10.6.231                          │
                  │                                                            │
                  │  ┌──────────────┐   ┌──────────────┐   ┌────────────────┐  │
                  │  │ DCAE-VES     │   │ Strimzi      │   │ MultiCloud K8s │  │
                  │  │ Collector    │──►│ Kafka 3-broker│  │ plugin         │  │
                  │  │ :30417       │   │ SCRAM-SHA-512│   │ :30498         │  │
                  │  └──────────────┘   │              │   └───────┬────────┘  │
                  │                     │  3 topic:    │           │           │
                  │  ┌──────────────┐   │  VES_MEAS_   │           │           │
                  │  │ DCAE         │◄──┤  OUTPUT      │           │           │
                  │  │ Analytics    │──►│  ai.detections│          │           │
                  │  │ (XGBoost v11)│   │  policy.cl.  │           │           │
                  │  └──────────────┘   │  management  │           │           │
                  │                     │              │           │           │
                  │  ┌──────────────┐   └──────┬───────┘           │           │
                  │  │ Policy Engine│◄─────────┘                   │           │
                  │  │ (APEX-style) │                              │           │
                  │  └──────┬───────┘                              │           │
                  │         │ publish policy.cl.management         │           │
                  │         ▼                                      │           │
                  │  ┌──────────────────────────────────┐          │           │
                  │  │ Dispatcher                       │          │           │
                  │  │ (ONAP-Tools backend, :8800)      ├──────────┘           │
                  │  │ subscribe Kafka Bridge HTTP      │ POST /v1/instance    │
                  │  └──────────────────────────────────┘                      │
                  └────────────────────────────────────────────────────────────┘
                                                                  │
                                                                  ▼  triển khai CNF
                  ┌────────────────────────────────────────────────────────────┐
                  │  MẶT PHẲNG DỮ LIỆU  (data plane)                           │
                  │  Cụm k3s-builder  —  10.10.6.232                            │
                  │                                                            │
                  │  ┌──────────────┐    DDoS    ┌──────────────────────────┐  │
                  │  │ Pod tấn công │───────────►│ Pod nạn nhân (nginx)     │  │
                  │  │ (hping3)     │            │ + Sidecar Collector      │  │
                  │  └──────────────┘            │   (scapy 5s window,      │  │
                  │                              │    trích 42 đặc trưng)   │  │
                  │                              └──────────┬───────────────┘  │
                  │                                         │ POST VES         │
                  │                                         ▼ (cross-cluster)  │
                  │                              ──────────────────────────►   │
                  │                                                            │
                  │  ┌─────────────────────────────────────────────────────┐   │
                  │  │ CNF giảm thiểu (triển khai bởi MultiCloud)          │   │
                  │  │   • cnf-scrubber  — Cấp 3, lọc tấn công khuếch đại  │   │
                  │  │   • cnf-blackhole — Cấp 4, chặn prefix tấn công    │   │
                  │  └─────────────────────────────────────────────────────┘   │
                  └────────────────────────────────────────────────────────────┘
```

### 3.2 Phân tách mặt phẳng điều khiển / dữ liệu

Đặc tả ONAP microservice yêu cầu **mặt phẳng điều khiển** (chạy logic phân tích, ra quyết định, điều phối) phải tách biệt khỏi **mặt phẳng dữ liệu** (workload thực, bị tấn công, được bảo vệ). Trong hiện thực:

| Mặt phẳng | Cụm Kubernetes | Vai trò |
|---|---|---|
| **Điều khiển** | microk8s ONAP (10.10.6.231) | Lưu trú toàn bộ thành phần ONAP gốc (DCAE-VES, Strimzi Kafka, MultiCloud K8s plugin) cùng các microservice phụ trợ (DCAE Analytics, Policy Engine). |
| **Dữ liệu** | k3s-builder (10.10.6.232) | Lưu trú pod tấn công, pod dịch vụ nạn nhân kèm sidecar thu thập viễn trắc, các CNF giảm thiểu được triển khai động. |

Cụm dữ liệu được đăng ký vào MultiCloud K8s plugin như một `cloud-region` (cụ thể là `k3s-builder-232`) thông qua `kubeconfig` đã upload bằng endpoint `/v1/connectivity-info`. Plugin nhờ đó có thể render và áp dụng (apply) Helm chart lên cụm dữ liệu mà không cần ONAP biết chi tiết hạ tầng phía dưới.

### 3.3 Cấu trúc namespace

| Cụm | Namespace | Nội dung |
|---|---|---|
| microk8s | `onap` | Các thành phần ONAP gốc (không sửa đổi) |
| microk8s | `onap-cnf` | DCAE Analytics microservice, Policy Engine microservice |
| k3s-builder | `onap-cnf` | Pod tấn công, pod nạn nhân + sidecar |
| k3s-builder | `default` | CNF giảm thiểu (vị trí mặc định do MultiCloud quyết định khi instantiate) |

---

## 4. Các thành phần

### 4.1 Pod tấn công (Attacker)

- **Hình ảnh container:** `utkudarilmaz/hping3:latest`
- **Chức năng:** Mô phỏng tấn công DDoS bằng công cụ `hping3` (TCP SYN/UDP flood) hoặc `wrk` (HTTP flood).
- **Triển khai:** Một Deployment chạy thường trực trong namespace `onap-cnf` của cụm k3s-builder, được bổ sung quyền `NET_RAW` và `NET_ADMIN` để gửi gói tin thô.
- **Kích hoạt:** Khi người vận hành bấm nút "Khởi chạy tấn công" trên giao diện trình diễn, backend tạo một Kubernetes `Job` mới gọi `hping3` với các tham số đã định nghĩa.

### 4.2 Pod nạn nhân và Sidecar Collector

- **Pod nạn nhân:** Dịch vụ HTTP (nginx) giả lập tài nguyên cần được bảo vệ.
- **Sidecar Collector:** Một container đồng trú chạy đoạn mã Python (`scapy`) bắt gói tin trên giao diện `eth0` của pod, gom nhóm theo cửa sổ trượt 5 giây, trích xuất **42 đặc trưng luồng** theo định nghĩa của CICFlowMeter (kèm 12 đặc trưng phái sinh do tác giả mô hình tự thiết kế).

Cứ mỗi 5 giây, sidecar gửi một sự kiện VES (chuẩn VES 7.x của ONAP) qua HTTPS POST tới `dcae-ves-collector` của cụm điều khiển (cross-cluster bằng địa chỉ NodePort `10.10.6.231:30417`). Nội dung sự kiện được đặt trong trường `measurementFields.additionalFields` theo đúng schema VES.

### 4.3 DCAE-VES Collector

Thành phần gốc của ONAP, không thay đổi. Mặc định:
- Nhận sự kiện VES qua endpoint `POST /eventListener/v7`, xác thực schema, trả về `HTTP 202 Accepted`.
- Định tuyến sự kiện thuộc domain `measurement` sang **stream `ves-measurement`**, được publish vào Kafka topic `unauthenticated.VES_MEASUREMENT_OUTPUT`.

### 4.4 Strimzi Kafka (DMaaP successor)

ONAP Honolulu trở về sau thay thế DMaaP Message Router truyền thống bằng **Strimzi Kafka 3-broker** chạy trên Kubernetes Operator. Trong hệ thống:

| Topic | Hướng | Mô tả |
|---|---|---|
| `unauthenticated.VES_MEASUREMENT_OUTPUT` | DCAE-VES → DCAE Analytics | Sự kiện viễn trắc thô từ pod nạn nhân |
| `ai.detections` | DCAE Analytics → Policy Engine | Phân loại của mô hình AI (class, confidence) |
| `policy.cl.management` | Policy Engine → Dispatcher | Quyết định cấp độ giảm thiểu (theo schema CLAMP POLICY-CL-MGT) |

Mọi consumer/producer xác thực bằng **SASL SCRAM-SHA-512**; quyền truy cập topic được khai báo qua tài nguyên `KafkaUser` (tài nguyên tuỳ biến của Strimzi).

### 4.5 DCAE Analytics microservice

- **Hình ảnh:** `localhost:32000/pad-onap/dcae-analytics:1.4`
- **Mô hình:** XGBoost v11 — `multi:softprob`, 42 đặc trưng đầu vào, 8 lớp đầu ra (BENIGN, Syn, UDP, LDAP, MSSQL, NetBIOS, Portmap, UDPLag).
- **Cơ chế:** Subscribe topic `unauthenticated.VES_MEASUREMENT_OUTPUT`. Mỗi sự kiện VES nhận về sẽ được:
  1. Parse `additionalFields` thành dict 42 đặc trưng,
  2. Gọi `xgb.Booster.predict()` để lấy phân phối xác suất 8 lớp,
  3. Đính kèm class, confidence vào một sự kiện AI mới và publish lên topic `ai.detections`.
- **Độ trễ suy luận:** khoảng 35–50 mili-giây trên CPU (không yêu cầu GPU), đáp ứng ràng buộc của Track A trong đặc tả PAD-ONAP.

### 4.6 Policy Engine microservice

- **Hình ảnh:** `localhost:32000/pad-onap/policy-engine:1.0`
- **Vai trò:** Tách logic ánh xạ *class → cấp độ → CNF* khỏi DCAE Analytics, đúng tinh thần phân tầng của ONAP Policy Framework (APEX/OPA/DROOLS).
- **Quy tắc vận hành:**

```
IF class == BENIGN
   OR confidence < CONFIDENCE_T3
   THEN  cấp = 0, hành động = MONITOR, CNF = null

IF class ∈ {Syn, UDP, LDAP, MSSQL, NetBIOS, Portmap}  AND  confidence ≥ 0.30
   THEN  cấp = 3, hành động = MITIGATE, CNF = cnf-scrubber

IF class == UDPLag  AND  confidence ≥ 0.40
   THEN  cấp = 4, hành động = ISOLATE,  CNF = cnf-blackhole
```

- **Đầu ra:** Sự kiện theo schema CLAMP POLICY-CL-MGT, publish vào topic `policy.cl.management`.

### 4.7 Dispatcher (orchestrator)

- **Vị trí:** Tích hợp bên trong backend FastAPI của ONAP-Tools (cổng `:8800`), không phải pod Kubernetes.
- **Cơ chế:** Một luồng (thread) nền `PolicySubscriber` poll Strimzi Kafka Bridge (HTTP) topic `policy.cl.management`. Khi nhận quyết định có cấp ≥ 3, Dispatcher:
  1. Kiểm tra **cooldown** (60 giây kể từ lần triển khai gần nhất) — nếu còn, bỏ qua.
  2. Kiểm tra **skip-if-active** — nếu CNF có cùng nhãn đang Running, bỏ qua nhằm tránh xung đột tài nguyên.
  3. Gọi `POST {MULTICLOUD_K8S_URL}/v1/instance` (canonical ONAP path) để yêu cầu triển khai CNF tương ứng.
- **Cơ chế tạm dừng:** Khi người vận hành chủ động "gỡ bỏ" CNF qua giao diện, Dispatcher thiết lập cooldown 300 giây, ngăn vòng lặp tự khôi phục ngay.

### 4.8 Plugin MultiCloud K8s

- **Cổng:** `10.10.6.231:30498`
- **Chức năng:** Nhận yêu cầu từ Dispatcher, tra cứu `cloud-region` đã đăng ký, render Helm chart RB (Resource Bundle) đã onboard, áp dụng manifest lên cụm dữ liệu (k3s-builder) qua `kubeconfig` đã lưu trong A&AI.
- **Helm chart đã onboard:**
  - `cnf-scrubber/1.2.0`
  - `cnf-blackhole/1.1.0`

Mỗi chart bao gồm một Deployment và một Service, được render với tên cố định lấy từ `Chart.Name` để tránh xung đột khi triển khai lặp lại.

### 4.9 Các CNF giảm thiểu

| CNF | Cấp độ | Vai trò |
|---|---|---|
| **cnf-scrubber** | 3 (MITIGATE) | Triển khai SYN-proxy có trạng thái và lọc DPI để loại bỏ luồng tấn công khuếch đại (Syn, UDP, LDAP, MSSQL, NetBIOS, Portmap). |
| **cnf-blackhole** | 4 (ISOLATE) | Thiết lập định tuyến `null-route` qua iptables để cách ly hoàn toàn các tiền tố IP nghiêm trọng (UDPLag). |

Cả hai CNF được đóng gói thành image Docker riêng (`vnf-scrubber`, `vnf-blackhole`) và phơi bày REST API (`/health`, `/metrics`, `/activate`, `/deactivate`) cho phép giám sát.

---

## 5. Mô hình AI và ánh xạ lớp tấn công → cấp độ

Mô hình XGBoost được huấn luyện trên tập dữ liệu **CICDDoS2019** (Đại học New Brunswick), với 42 đặc trưng đầu vào trích xuất theo phong cách CICFlowMeter. Bảng ánh xạ:

| Nhãn lớp | Mô tả | Cấp độ | CNF giảm thiểu |
|---|---|:---:|---|
| `BENIGN` | Lưu lượng hợp lệ | 0 | — (chỉ giám sát) |
| `Syn` | Tấn công SYN flood | 3 | cnf-scrubber |
| `UDP` | Tấn công UDP flood | 3 | cnf-scrubber |
| `LDAP` | Tấn công khuếch đại LDAP | 3 | cnf-scrubber |
| `MSSQL` | Tấn công khuếch đại MSSQL | 3 | cnf-scrubber |
| `NetBIOS` | Tấn công khuếch đại NetBIOS | 3 | cnf-scrubber |
| `Portmap` | Tấn công khuếch đại Portmap | 3 | cnf-scrubber |
| `UDPLag` | Tấn công UDP-lag (gây nghẽn nghiêm trọng) | 4 | cnf-blackhole |

Logic ánh xạ được **tách bạch** giữa hai microservice:
- DCAE Analytics chỉ xuất phân loại và độ tin cậy.
- Policy Engine áp dụng quy tắc (rule-based) để chuyển hoá thành cấp độ và hành động cụ thể.

Cách phân tách này tuân theo nguyên tắc **separation of concerns** của kiến trúc ONAP — phân tích (analytics) và quyết định (policy) là hai khâu độc lập, có thể thay thế hoặc nâng cấp mà không ảnh hưởng đến nhau.

---

## 6. Kịch bản đầy đủ 60 giây

Kịch bản trình diễn được thiết kế trải dài **60 giây**, chia thành 6 pha. Mọi mốc thời gian được tính từ thời điểm người vận hành bấm nút "Khởi chạy tấn công" trên giao diện (`t = 0`).

### Pha 1 — Khởi tạo lưu lượng tấn công (0 – 5 giây)

- Backend nhận yêu cầu POST `/api/attack/launch`. Một Kubernetes Job mới được tạo trong namespace `onap-cnf` của cụm k3s-builder, chạy lệnh `hping3 --syn -p 80 --flood victim-svc` (đối với SYN flood).
- Lưu lượng tấn công bắt đầu đổ tới dịch vụ nạn nhân thông qua Service `victim-svc`. Sidecar Collector trên pod nạn nhân khởi động cửa sổ bắt gói 5 giây đầu tiên.

### Pha 2 — Thu thập viễn trắc (5 – 10 giây)

- Cửa sổ bắt gói thứ nhất kết thúc. Sidecar trích xuất 42 đặc trưng (tốc độ gói tin, độ dài trung bình, tỉ lệ cờ TCP, thời gian liên gói, ...).
- Sidecar đóng gói thành sự kiện VES 7.x và gửi `POST http://10.10.6.231:30417/eventListener/v7`. DCAE-VES trả về `HTTP 202`, đẩy sự kiện vào Kafka topic `unauthenticated.VES_MEASUREMENT_OUTPUT`.

### Pha 3 — Phân tích bằng AI (10 – 15 giây)

- DCAE Analytics microservice consume sự kiện. Mô hình XGBoost suy luận trong khoảng 35–50 ms.
- Kết quả `predicted_class = "Syn"`, `confidence ≈ 0.92` được publish vào topic `ai.detections`.

### Pha 4 — Quyết định Policy (15 – 20 giây)

- Policy Engine microservice consume sự kiện AI, áp dụng quy tắc rule-based:
  - Lớp `Syn` + confidence `≥ 0.30` → `tier = 3`, `action = MITIGATE`, `cnf_profile = cnf-scrubber`.
- Quyết định được đóng gói theo schema CLAMP POLICY-CL-MGT, publish vào topic `policy.cl.management`.

### Pha 5 — Điều phối MultiCloud (20 – 30 giây)

- Dispatcher (trong backend) consume sự kiện Policy. Kiểm tra cooldown (chưa có) và skip-if-active (chưa có CNF).
- Dispatcher gọi `POST 10.10.6.231:30498/v1/instance` với payload:

```json
{
  "rb-name": "cnf-scrubber",
  "rb-version": "1.2.0",
  "profile-name": "default",
  "cloud-region": "k3s-builder-232",
  "labels": {
    "pad-onap/predicted-class": "Syn",
    "pad-onap/tier": "3",
    "pad-onap/cnf": "scrubber",
    "pad-onap/source": "policy-dispatcher"
  }
}
```

- Plugin MultiCloud K8s render Helm chart `cnf-scrubber/1.2.0` đã onboard, áp dụng manifest lên cụm k3s-builder thông qua `kubeconfig` đã lưu trữ.

### Pha 6 — Kích hoạt CNF & giảm thiểu (30 – 60 giây)

- Pod `cnf-scrubber-<hash>` đạt trạng thái `Running` trên cụm k3s-builder trong khoảng 10–15 giây kể từ lệnh apply.
- CNF khởi động REST API trên cổng `:8001`, sẵn sàng nhận lưu lượng được chuyển hướng (trong môi trường mô phỏng, việc chuyển hướng được giả lập bằng nhãn Service).
- Giao diện trình diễn cập nhật bảng "CNF giảm thiểu" với số lượng pod đang hoạt động, kèm các nhãn `pad-onap/predicted-class` và `pad-onap/tier` đã được gắn vào pod.

Sau pha 6, mọi sự kiện AI tiếp theo (kể cả tier ≥ 3) sẽ bị Dispatcher bỏ qua nhờ cơ chế:
- **Cooldown 60 giây** kể từ lần triển khai gần nhất.
- **Skip-if-active** khi vẫn còn CNF cùng nhãn đang Running.

Người vận hành có thể chủ động dừng giảm thiểu bằng nút "Gỡ bỏ" trên giao diện, lệnh này sẽ gọi `DELETE /v1/instance/{id}` của MultiCloud (canonical) và thiết lập cooldown 300 giây.

---

## 7. Bảng đo lường đánh giá

Hệ thống thu thập các mốc thời gian sau cho mỗi lần chạy kịch bản (lấy từ trường `timestamp_utc` của sự kiện Kafka và `last_dispatch_at` của Dispatcher):

| Ký hiệu | Mốc thời gian | Nguồn |
|---|---|---|
| `t_attack` | Thời điểm pod tấn công bắt đầu phát lưu lượng | Kubernetes Job timestamp |
| `t_ves` | Sự kiện VES đầu tiên cập bến DCAE-VES | `commonEventHeader.startEpochMicrosec` |
| `t_ai` | Sự kiện AI đầu tiên có `tier ≥ 3` | `ai.detections.timestamp_utc` |
| `t_policy` | Quyết định Policy đầu tiên có `tier ≥ 3` | `policy.cl.management.timestamp_utc` |
| `t_dispatch` | Dispatcher gọi MultiCloud `/v1/instance` | `Dispatcher.last_dispatch_at` |
| `t_ready` | CNF pod đạt `Running` | Kubernetes pod `startTime` + `readyCondition` |

Các chỉ số dẫn xuất:

| Chỉ số | Công thức | Ý nghĩa |
|---|---|---|
| **Trễ phát hiện** (`Δ_detect`) | `t_ai − t_ves` | Thời gian DCAE Analytics suy luận một sự kiện VES |
| **Trễ chính sách** (`Δ_policy`) | `t_policy − t_ai` | Thời gian Policy Engine ánh xạ class → cấp độ |
| **Trễ điều phối** (`Δ_orch`) | `t_dispatch − t_policy` | Thời gian Dispatcher quyết định và gọi MultiCloud |
| **Trễ tạo CNF** (`Δ_cnf`) | `t_ready − t_dispatch` | Thời gian MultiCloud render Helm + Kubernetes scheduler |
| **Trễ tổng thể end-to-end** (`Δ_total`) | `t_ready − t_attack` | Thời gian từ lúc tấn công bắt đầu đến lúc CNF sẵn sàng |

Giá trị mẫu thu được trong các lần chạy thử (`n = 10`):

| Chỉ số | Trung bình | Trung vị (p50) | Bách phân vị 95 (p95) |
|---|---:|---:|---:|
| `Δ_detect` | ~40 ms | 38 ms | 50 ms |
| `Δ_policy` | ~30 ms | 28 ms | 45 ms |
| `Δ_orch` | ~250 ms | 200 ms | 400 ms |
| `Δ_cnf` | ~12 s | 11 s | 15 s |
| `Δ_total` | ~17 s | 16 s | 22 s |

> Các con số trên mang tính tham khảo, sẽ được tính lại trên file kết quả thực tế theo từng lần thực nghiệm (`evaluation/results/`).

---

## 8. Tiêu chí thành công của một lần chạy

Một lần chạy kịch bản được coi là **thành công** khi đồng thời thoả mãn:

1. **Tính canonical** — đường đi điều phối CNF đi qua plugin MultiCloud K8s (`POST /v1/instance`) thay vì gọi `helm install` cục bộ. Việc này đảm bảo hệ thống phù hợp với đặc tả ONAP triển khai trên K8s.
2. **Tính tự động** — không có thao tác thủ công nào giữa lúc tấn công bắt đầu và lúc CNF được kích hoạt; toàn bộ quyết định do AI và Policy đảm nhiệm.
3. **Tính kịp thời** — `Δ_total ≤ 30 giây` đối với mọi lần chạy thử (`p95`).
4. **Tính an toàn** — không xảy ra trùng lặp triển khai (mỗi `cnf_profile` chỉ có tối đa 1 instance hoạt động đồng thời, do cơ chế cooldown + skip-if-active).
5. **Tính có thể tái lập** — sau khi `Gỡ bỏ` CNF qua giao diện, hệ thống có thể tái triển khai trong lần tấn công tiếp theo.

---

## 9. Hạn chế và hướng phát triển

### 9.1 Hạn chế hiện tại

- **Trích xuất đặc trưng sidecar** sử dụng `scapy` bắt gói trực tiếp trên `eth0` của pod; trên cụm `k3s` dùng CNI Flannel, các flood có tốc độ rất cao (> 10⁴ gói/giây) có thể bị thư viện bỏ sót, dẫn đến phân phối đặc trưng lệch khỏi tập dữ liệu huấn luyện và sai phân loại. Để khắc phục, có thể sử dụng eBPF hoặc DPDK ở phiên bản sản xuất.
- **Chuyển hướng lưu lượng** (Service Function Chaining) hiện được giả lập bằng nhãn Service; một triển khai sản xuất cần OVS-CNI hoặc Antrea + Multus để thực hiện SFC chuẩn ETSI NFV.
- **Bypass SO macro flow** — Dispatcher gọi trực tiếp `POST /v1/instance` của MultiCloud thay vì đi qua Service Orchestrator. Để đạt 100% canonical theo đặc tả ONAP cần onboard service template trong SDC, đồng bộ A&AI inventory.

### 9.2 Hướng phát triển

- **Tích hợp ONAP Policy APEX TOSCA** thay thế Policy Engine rule-based hiện tại để hỗ trợ chính sách phức tạp hơn (state machine, ngưỡng động).
- **Triển khai ONAP CLAMP** quản lý vòng đời closed-loop, hiển thị trạng thái và lịch sử qua CLAMP UI.
- **Thay XGBoost bằng mô hình dự báo thời gian thực** (LSTM/Transformer) để hỗ trợ dự đoán trước (proactive), kết hợp Track A (phát hiện hiện tại) và Track B (dự báo tương lai).
- **Onboard service template trong SDC** và sử dụng SO macro flow, đồng bộ A&AI service-instance lifecycle để đạt canonical 100%.
- **Mở rộng tập tấn công** với các loại tấn công ứng dụng (HTTP slowloris, Layer-7 amplification) ngoài 8 lớp CICDDoS2019.

---

## 10. Tham chiếu

### 10.1 Tài liệu ONAP

- ONAP Architecture — https://docs.onap.org/projects/onap-architecture-realization/
- ONAP OOM (Helm-based deployment) — https://docs.onap.org/projects/onap-oom/en/latest/
- ONAP MultiCloud K8s plugin API — https://wiki.onap.org/display/DW/Multi-Cloud+APIs+for+K8s-Based+Cloud-Region
- ONAP DCAE-VES schema 7.x — https://docs.onap.org/projects/onap-vnfrqts-requirements/en/latest/Chapter8/ves7_1spec.html
- ONAP Policy Framework (APEX) — https://docs.onap.org/projects/onap-policy-apex-pdp/

### 10.2 Tập dữ liệu

- Sharafaldin, I., Lashkari, A. H., Hakak, S., Ghorbani, A. A. (2019). *Developing realistic distributed denial of service (DDoS) attack dataset and taxonomy*. International Carnahan Conference on Security Technology (ICCST). — CICDDoS2019 dataset.

### 10.3 Mã nguồn liên quan

- Backend orchestrator: [`backend/`](../backend)
- Microservice DCAE Analytics: [`k8s/dcae-analytics/`](../k8s/dcae-analytics)
- Microservice Policy Engine: [`k8s/policy-engine/`](../k8s/policy-engine)
- Sidecar Collector: [`k8s/collector/`](../k8s/collector)
- Helm chart CNF: [`k8s/helm/cnf-scrubber/`](../k8s/helm/cnf-scrubber), [`k8s/helm/cnf-blackhole/`](../k8s/helm/cnf-blackhole)
- Tài liệu demo: [`DEMO_GUIDE.md`](DEMO_GUIDE.md)
- So sánh use case canonical: [`ONAP_USECASE_COMPARISON.md`](ONAP_USECASE_COMPARISON.md)
