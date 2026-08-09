# 📊 Dashboard Field Calculation Reference

> **Dự án:** GraphSAGE NIDS — Real-time Network Intrusion Detection  
> **File nguồn:** `src/api/realtime_server.py`  
> **Mô hình:** E-GraphSAGE, dataset `nf-cse-cic-ids2018-v2`

---

## Kiến trúc luồng dữ liệu

```
Zeek (sniff traffic)
  │  ghi mỗi kết nối vào /opt/zeek/logs/current/conn.log
  ▼
_tail_conn_log()              ← Python đọc dòng mới liên tục (polling 0.5s)
  │  mỗi dòng = 1 network flow (row dict)
  ▼
_is_dashboard_traffic()       ← lọc bỏ traffic của chính trang web (:8000)
  │
  ▼
SlidingWindowBuffer.add(row)  ← gom flow vào cửa sổ trượt
  │  khi đủ WINDOW_SIZE flow → trả về DataFrame window
  ▼
RealtimeDetector.predict_window(window)  ← GraphSAGE suy luận
  │  trả về DataFrame với cột pred_label (0/1) và pred_proba (0.0–1.0)
  ▼
WebSocket broadcast            ← gửi JSON sang trình duyệt
  │  2 loại message: "progress" và "window_result"
  ▼
JavaScript ws.onmessage()      ← cập nhật DOM
```

---

## I. Header & Trạng thái kết nối

### 🟢 Chấm Live / Disconnected

| Trạng thái | Điều kiện | Màu |
|---|---|---|
| **Live** | `ws.onopen` kích hoạt (WebSocket kết nối thành công) | Xanh nhấp nháy |
| **Connecting…** | Trạng thái ban đầu khi tải trang | Xám |
| **Disconnected** | `ws.onclose` kích hoạt (server tắt/lỗi mạng) | Đỏ tĩnh |

**Code:**
```javascript
ws.onopen  = () => { liveText.textContent = t('live'); }
ws.onclose = () => { liveDot.className = "dot dead"; }
```

---

## II. Thanh Legend (dòng IP màu)

```
● Attacker  192.168.207.194
● Victim    192.168.207.199
● Monitor   192.168.207.200
```

- **Hardcode** trong file Python tại dòng khai báo hằng số:
  ```python
  MONITOR_IP    = "192.168.207.200"
  VICTIM_IP     = "192.168.207.199"
  ATTACKER_IP   = "192.168.207.194"
  ```
- Khi IP nguồn (`IPV4_SRC_ADDR`) của 1 flow **== ATTACKER_IP**, cell đó tô **đỏ đậm** trong bảng.
- Note bên phải: "Traffic tới cổng :8000 đã loại khỏi phân tích" — do hàm `_is_dashboard_traffic()` lọc bỏ.

---

## III. Thanh tiến trình (Progress Bar)

### Tổng flow đã nhận

```python
# Python worker
total_flows += 1          # tăng mỗi khi đọc được 1 dòng mới từ conn.log
```

```javascript
// JavaScript
document.getElementById("total-flows-num").textContent = msg.total_flows
```

> Đây là **tổng số network connection** mà Zeek đã ghi và server đã đọc được kể từ khi khởi động, không tính dashboard traffic.

---

### Flow còn lại tới cửa sổ tiếp theo

```python
# SlidingWindowBuffer
def flows_until_next_window(self) -> int:
    return self.window_size - len(self.buffer)
```

```javascript
// Thanh progress bar
const pct = 100 * (msg.window_size - msg.flows_until_next_window) / msg.window_size
bar.style.width = pct + "%"
```

> Model **không phân tích từng flow** riêng lẻ mà gom lại thành một **cửa sổ** kích thước `WINDOW_SIZE`. Ví dụ nếu `WINDOW_SIZE = 2000`, phải đủ 2000 flow mới chạy 1 lần.

---

### Flow mới nhất (dòng nhỏ phía dưới)

```python
"last_flow": {
    "src":   f"{row['id.orig_h']}:{row['id.orig_p']}",   # IP:Port nguồn
    "dst":   f"{row['id.resp_h']}:{row['id.resp_p']}",   # IP:Port đích
    "proto": _proto_name(row.get("proto", "?")),          # TCP/UDP/ICMP
}
```

> Cập nhật **mỗi flow** (message type `"progress"`), không chờ đủ cửa sổ.

---

## IV. 5 Stat Cards

### Card 1 — Cửa sổ đã xử lý (Windows Processed)

```javascript
// Tăng 1 mỗi khi nhận được message loại "window_result"
totalWindows++
```

> Mỗi lần model GraphSAGE chạy xong 1 batch = 1 cửa sổ. Nếu card này = 0, có nghĩa là chưa đủ flow để chạy model lần nào.

---

### Card 2 — Flow Attack

```python
# Python: trong mỗi cửa sổ
attacks = result[result["pred_label"] == 1]
"num_attack": int(len(attacks))
```

```javascript
// JavaScript: cộng dồn qua các cửa sổ
totalAttack += msg.num_attack
```

> **Cộng dồn** từ tất cả cửa sổ đã xử lý kể từ khi tải trang. Reset khi nhấn nút Reset.

---

### Card 3 — Flow Benign (Bình thường)

```python
benigns = result[result["pred_label"] == 0]
"num_benign": int(len(benigns))
```

```javascript
totalBenign += msg.num_benign
```

> Tương tự Attack, cộng dồn qua các cửa sổ.

---

### Card 4 — Thời gian suy luận AI

```python
import time

t0       = time.perf_counter()
result   = detector.predict_window(window)          # ← GraphSAGE chạy ở đây
infer_ms = (time.perf_counter() - t0) * 1000       # đổi giây → mili-giây

"infer_ms": round(infer_ms, 1)
```

```javascript
inferEl.innerHTML = `${msg.infer_ms.toFixed(1)}<span class='unit'>ms</span>`
```

> Đo thời gian **thực tế** từ lúc gọi model đến khi có kết quả. Bao gồm: feature engineering + graph construction + forward pass của GraphSAGE. Hiển thị giá trị của cửa sổ **gần nhất** (không cộng dồn).

---

### Card 5 — Tỉ lệ Attack (%)

```javascript
const total = totalAttack + totalBenign
const rate  = total > 0 ? (totalAttack / total * 100).toFixed(1) : 0
```

> **Công thức:** `Attack% = tổng_flow_attack / (tổng_flow_attack + tổng_flow_benign) × 100`  
> Tính trên **toàn bộ session** (cộng dồn từ đầu), không phải chỉ cửa sổ cuối.

---

## V. Bảng "Traffic gần nhất"

```python
# Python: lấy 15 flow cuối của cửa sổ vừa xử lý
"recent": _flow_records(result.tail(15), avail_cols + ["pred_label"])
```

| Cột | Nguồn dữ liệu | Ghi chú |
|---|---|---|
| **Giờ/Time** | `ts` (UNIX timestamp từ Zeek) | `new Date(ts * 1000).toLocaleTimeString()` |
| **Nguồn/Source** | `IPV4_SRC_ADDR : L4_SRC_PORT` | Tô đỏ nếu IP == ATTACKER_IP |
| **Đích/Destination** | `IPV4_DST_ADDR : L4_DST_PORT` | |
| **Proto** | `PROTOCOL` (số) → tên | `6→TCP`, `17→UDP`, `1→ICMP`, `58→ICMPv6` |
| **Kết quả/Result** | `pred_label` | `1` → badge đỏ Attack, `0` → badge xanh Benign |

> **Quan trọng:** Đây là **snapshot 15 flow cuối** của cửa sổ vừa xử lý, **không phải** luồng realtime từng flow. Chỉ cập nhật mỗi lần model chạy xong.

---

## VI. Bảng "Cảnh báo Attack" (Attack Alerts)

```python
# Python: chỉ lấy flow bị dự đoán là Attack
attacks = result[result["pred_label"] == 1]
"attacks": _flow_records(attacks, avail_cols)
```

| Cột | Nguồn dữ liệu | Ghi chú |
|---|---|---|
| **Giờ/Time** | `ts` | Timestamp của flow |
| **Nguồn (Attacker)** | `IPV4_SRC_ADDR : L4_SRC_PORT` | Luôn tô đỏ |
| **Đích (Victim)** | `IPV4_DST_ADDR : L4_DST_PORT` | |
| **Proto** | `PROTOCOL` → tên | |
| **Xác suất/Confidence** | `pred_proba × 100` | Xác suất model cho là Attack (0–100%) |

```javascript
// Thêm vào đầu bảng (mới nhất lên trên)
aBody.prepend(tr)
// Giới hạn 40 dòng, xóa dòng cũ nhất nếu tràn
while (aBody.rows.length > 40) aBody.deleteRow(-1)
```

> Bảng này **tích lũy** qua các cửa sổ (không xóa khi có cửa sổ mới). Dòng mới nhất luôn ở trên cùng.

---

## VII. Top Cổng bị tấn công (Top Targeted Ports)

```python
# Python: chỉ đếm trên flow Attack, lấy top 5 port đích
if len(attacks) > 0 and "L4_DST_PORT" in attacks.columns:
    port_counts = attacks["L4_DST_PORT"].astype(str).value_counts().head(5)
    top_ports = {str(p): int(c) for p, c in port_counts.items()}
```

```javascript
// JavaScript: vẽ bar chart
const max = entries[0][1]  // port bị tấn công nhiều nhất = 100%
barWidth = (cnt / max * 100) + "%"
```

| Hiển thị | Cách tính |
|---|---|
| **Tên port** | `KNOWN_PORTS` dict: `22→SSH`, `80→HTTP`, `21→FTP`, `443→HTTPS`, `3306→MySQL`, `3389→RDP`, `23→Telnet`, `25→SMTP` |
| **Thanh bar** | Tỉ lệ so với port **bị tấn công nhiều nhất** (port đó = 100%) |
| **Số bên phải** | Số lần port đó xuất hiện trong flow Attack của **cửa sổ vừa xử lý** |

> ⚠️ Dữ liệu **chỉ từ cửa sổ gần nhất** (không cộng dồn), cập nhật sau mỗi lần model chạy.

---

## VIII. Biểu đồ Xu hướng Attack (Attack Trend)

```javascript
// Mỗi cửa sổ xử lý xong → push 1 điểm
trendData.push({ attack: msg.num_attack, benign: msg.num_benign })
// Chỉ giữ 50 cửa sổ gần nhất
if (trendData.length > 50) trendData.shift()
```

| Yếu tố | Mô tả |
|---|---|
| **Trục X** | Số thứ tự cửa sổ (`W1`, `W2`, …, `W50`) |
| **Trục Y** | Số lượng flow trong cửa sổ đó |
| **Đường đỏ** | `d.attack` — số flow Attack mỗi cửa sổ |
| **Đường xanh** | `d.benign` — số flow Benign mỗi cửa sổ |
| **Vùng tô** | Gradient fill bên dưới mỗi đường (thẩm mỹ) |
| **Giới hạn** | Tối đa 50 điểm, điểm cũ nhất bị xóa FIFO |

> Cập nhật mỗi khi có `window_result`. Vẽ lại bằng **Canvas 2D API** (không dùng thư viện).

---

## IX. Phân bổ Giao thức (Protocol Distribution)

```python
# Python: đếm TẤT CẢ flow (attack + benign) theo giao thức
if "PROTOCOL" in result.columns:
    for proto_num, cnt in result["PROTOCOL"].astype(str).value_counts().items():
        proto_dist[_proto_name(str(proto_num))] = int(cnt)
```

```javascript
// JavaScript: tính % và vẽ
const total = Object.values(dist).reduce((a, b) => a + b, 0)
pct = (cnt / total * 100).toFixed(1)
```

| Hiển thị | Cách tính |
|---|---|
| **Tên giao thức** | Map từ số IANA: `6→TCP` (xanh), `17→UDP` (vàng), `1→ICMP` (cyan) |
| **Thanh bar** | `cnt / tổng_tất_cả_flow × 100%` |
| **Số %** | Phần trăm của giao thức đó trong cửa sổ vừa xử lý |

> Khác với Top Ports: đếm trên **tất cả flow** (kể cả Benign), không chỉ Attack.  
> Cũng chỉ dữ liệu **cửa sổ gần nhất**.

---

## X. Tóm tắt: Dữ liệu nào cộng dồn, dữ liệu nào chỉ từ cửa sổ gần nhất?

| Phần giao diện | Phạm vi dữ liệu | Reset khi nào |
|---|---|---|
| Tổng flow đã nhận | Toàn session | Restart server |
| Cửa sổ đã xử lý | Toàn session | Nhấn Reset / tải lại trang |
| Flow Attack (stat card) | Toàn session (cộng dồn) | Nhấn Reset |
| Flow Benign (stat card) | Toàn session (cộng dồn) | Nhấn Reset |
| Tỉ lệ Attack % | Toàn session | Nhấn Reset |
| Thời gian suy luận AI | Cửa sổ gần nhất | — |
| Bảng Traffic gần nhất | 15 flow của cửa sổ gần nhất | Mỗi cửa sổ mới |
| Bảng Cảnh báo Attack | Tích lũy (tối đa 40 dòng) | Nhấn Reset |
| Top Cổng bị tấn công | Cửa sổ gần nhất | Mỗi cửa sổ mới |
| Xu hướng Attack | 50 cửa sổ gần nhất (sliding) | Nhấn Reset |
| Phân bổ Giao thức | Cửa sổ gần nhất | Mỗi cửa sổ mới |

---

## XI. Message Protocol (WebSocket JSON)

### Message type: `"progress"` — Gửi sau **mỗi flow**

```json
{
  "type": "progress",
  "total_flows": 248,
  "skipped_dashboard": 12,
  "flows_until_next_window": 1752,
  "window_size": 2000,
  "last_flow": {
    "src": "192.168.207.194:54321",
    "dst": "192.168.207.199:22",
    "proto": "TCP"
  }
}
```

### Message type: `"window_result"` — Gửi sau **mỗi cửa sổ**

```json
{
  "type": "window_result",
  "num_flows": 2000,
  "num_attack": 347,
  "num_benign": 1653,
  "infer_ms": 142.5,
  "top_ports": { "22": 312, "80": 35 },
  "proto_dist": { "TCP": 1950, "UDP": 48, "ICMP": 2 },
  "attacks": [
    {
      "ts": 1723186800.123,
      "IPV4_SRC_ADDR": "192.168.207.194",
      "L4_SRC_PORT": 54321,
      "IPV4_DST_ADDR": "192.168.207.199",
      "L4_DST_PORT": 22,
      "PROTOCOL": 6,
      "pred_proba": 0.9873
    }
  ],
  "recent": [ "... 15 flow cuối ..." ]
}
```

---

*Tài liệu này được tạo dựa trên phân tích source code `src/api/realtime_server.py`*
