"""Phase F: FastAPI server -- tail conn.log, gom cua so flow, suy luan GraphSAGE, day ket qua
real-time ra trinh duyet qua WebSocket. Xem docs/graphsage/05_demo_realtime_setup.md muc 8.

Chay: PYTHONPATH=src venv/bin/uvicorn api.realtime_server:app --host 0.0.0.0 --port 8000

GIOI HAN DA BIET: neu Zeek xoay vong conn.log giua luc demo, restart lai server nay la du.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Iterator

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

from api.infer import RealtimeDetector
from api.window_buffer import SlidingWindowBuffer
from graph.config import WINDOW_OVERLAP, WINDOW_SIZE_BY_DATASET

CONN_LOG_PATH = Path("/opt/zeek/logs/current/conn.log")
PROCESSED_DIR = Path("data/processed")
DATASET = "nf-cse-cic-ids2018-v2"
POLL_INTERVAL = 0.5
WINDOW_SIZE = WINDOW_SIZE_BY_DATASET[DATASET]

MONITOR_IP = "192.168.207.200"
DASHBOARD_PORT = "8000"
VICTIM_IP = "192.168.207.199"
ATTACKER_IP = "192.168.207.194"

_clients: set[WebSocket] = set()
_loop: asyncio.AbstractEventLoop | None = None

PROTO_MAP = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}


def _proto_name(proto: str) -> str:
    return PROTO_MAP.get(str(proto), f"P{proto}")


def _is_dashboard_traffic(row: dict[str, str]) -> bool:
    return (row.get("id.resp_h") == MONITOR_IP and row.get("id.resp_p") == DASHBOARD_PORT) or (
        row.get("id.orig_h") == MONITOR_IP and row.get("id.orig_p") == DASHBOARD_PORT
    )


def _tail_conn_log(path: Path) -> Iterator[dict[str, str] | None]:
    while not path.exists():
        yield None
    with open(path, encoding="utf-8") as f:
        fields: list[str] | None = None
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
        f.seek(0, 2)
        while True:
            pos = f.tell()
            line = f.readline()
            if not line or not line.endswith("\n"):
                f.seek(pos)
                yield None
                continue
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                continue
            if fields is None:
                continue
            values = line.rstrip("\n").split("\t")
            if len(values) != len(fields):
                continue
            yield dict(zip(fields, values))


def _broadcast_threadsafe(message: dict) -> None:
    assert _loop is not None
    payload = json.dumps(message, default=str, ensure_ascii=False)
    for ws in list(_clients):
        asyncio.run_coroutine_threadsafe(_safe_send(ws, payload), _loop)


async def _safe_send(ws: WebSocket, payload: str) -> None:
    try:
        await ws.send_text(payload)
    except Exception:
        _clients.discard(ws)


def _flow_records(df, cols: list[str]) -> list[dict]:
    return df[cols].to_dict("records")


def _worker() -> None:
    print(f"[realtime_server] nap model + scaler ({DATASET}) ...")
    detector = RealtimeDetector(PROCESSED_DIR, DATASET)
    print(f"[realtime_server] da nap xong. WINDOW_SIZE={WINDOW_SIZE}, overlap={WINDOW_OVERLAP}")
    buffer = SlidingWindowBuffer(WINDOW_SIZE, WINDOW_OVERLAP)
    total_flows = 0
    skipped_dashboard = 0

    for row in _tail_conn_log(CONN_LOG_PATH):
        if row is None:
            time.sleep(POLL_INTERVAL)
            continue

        if _is_dashboard_traffic(row):
            skipped_dashboard += 1
            continue

        total_flows += 1
        window = buffer.add(row)
        proto_raw = row.get("proto", row.get("ip_proto", "?"))
        _broadcast_threadsafe(
            {
                "type": "progress",
                "total_flows": total_flows,
                "skipped_dashboard": skipped_dashboard,
                "flows_until_next_window": buffer.flows_until_next_window(),
                "window_size": WINDOW_SIZE,
                "last_flow": {
                    "src": "{}:{}".format(row.get("id.orig_h"), row.get("id.orig_p")),
                    "dst": "{}:{}".format(row.get("id.resp_h"), row.get("id.resp_p")),
                    "proto": _proto_name(proto_raw),
                },
            }
        )

        if window is None:
            continue

        t0 = time.perf_counter()
        result = detector.predict_window(window)
        infer_ms = (time.perf_counter() - t0) * 1000

        attacks = result[result["pred_label"] == 1]
        benigns = result[result["pred_label"] == 0]
        print("[realtime_server] cua so: {} flow, {} Attack | {:.1f} ms".format(
            len(result), len(attacks), infer_ms))

        top_ports: dict[str, int] = {}
        if len(attacks) > 0 and "L4_DST_PORT" in attacks.columns:
            port_counts = attacks["L4_DST_PORT"].astype(str).value_counts().head(5)
            top_ports = {str(p): int(c) for p, c in port_counts.items()}

        proto_dist: dict[str, int] = {}
        if "PROTOCOL" in result.columns:
            for proto_num, cnt in result["PROTOCOL"].astype(str).value_counts().items():
                proto_dist[_proto_name(str(proto_num))] = int(cnt)

        base_cols = ["ts", "uid", "IPV4_SRC_ADDR", "L4_SRC_PORT",
                     "IPV4_DST_ADDR", "L4_DST_PORT", "pred_proba", "PROTOCOL"]
        avail_cols = [c for c in base_cols if c in result.columns]

        _broadcast_threadsafe(
            {
                "type": "window_result",
                "num_flows": int(len(result)),
                "num_attack": int(len(attacks)),
                "num_benign": int(len(benigns)),
                "infer_ms": round(infer_ms, 1),
                "top_ports": top_ports,
                "proto_dist": proto_dist,
                "attacks": _flow_records(attacks, avail_cols),
                "recent": _flow_records(result.tail(15), avail_cols + ["pred_label"]),
            }
        )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    global _loop
    _loop = asyncio.get_event_loop()
    threading.Thread(target=_worker, daemon=True).start()
    yield


app = FastAPI(title="GraphSAGE NIDS - Demo real-time", lifespan=lifespan)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()
    _clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        _clients.discard(websocket)


_INDEX_HTML = """<!doctype html>
<html lang="vi" id="html-root">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GraphSAGE NIDS &mdash; Real-time Monitor</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
  :root {
    color-scheme: dark;
    --page:#080c10;--surface:#111418;--surface-2:#181c22;--surface-3:#1e232a;
    --ink:#f0f2f5;--ink-2:#b0b8c8;--muted:#606878;
    --border:rgba(255,255,255,0.08);--border-2:rgba(255,255,255,0.14);
    --blue:#4a9eff;--yellow:#f5a623;--red:#ff6b6b;
    --good:#2ecc71;--critical:#ff4444;--purple:#a78bfa;--cyan:#22d3ee;
  }
  :root[data-theme="light"] {
    color-scheme: light;
    --page:#f4f6fb;--surface:#ffffff;--surface-2:#eef2f7;--surface-3:#e2e8f0;
    --ink:#0f172a;--ink-2:#334155;--muted:#64748b;
    --border:rgba(0,0,0,0.08);--border-2:rgba(0,0,0,0.15);
    --blue:#2563eb;--yellow:#d97706;--red:#dc2626;
    --good:#16a34a;--critical:#dc2626;--purple:#7c3aed;--cyan:#0891b2;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{overflow-x:hidden;min-height:100vh}
  body{
    background:var(--page);
    background-image:
      radial-gradient(ellipse at 10% 0%,rgba(74,158,255,.06) 0%,transparent 50%),
      radial-gradient(ellipse at 90% 100%,rgba(255,68,68,.04) 0%,transparent 50%);
    color:var(--ink);font-family:'Inter',system-ui,sans-serif;
    padding:24px clamp(16px,4vw,36px) 56px;font-size:14px;line-height:1.5;
  }
  header{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:24px;padding-bottom:20px;border-bottom:1px solid var(--border)}
  .brand{display:flex;align-items:center;gap:14px}
  .brand-icon{width:40px;height:40px;border-radius:10px;background:linear-gradient(135deg,#1a3a5c,#2d5a8e);display:flex;align-items:center;justify-content:center;font-size:20px;flex:none;border:1px solid rgba(74,158,255,.3);box-shadow:0 0 20px rgba(74,158,255,.15)}
  h1{font-size:20px;font-weight:700;letter-spacing:-.02em}
  h1 .accent{color:var(--blue)}
  .sub{color:var(--muted);font-size:12px;margin-top:2px}
  .header-right{display:flex;align-items:center;gap:10px}
  .live{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--ink-2);background:var(--surface);border:1px solid var(--border);padding:7px 16px;border-radius:999px}
  .live .dot{width:7px;height:7px;border-radius:50%;background:var(--good);box-shadow:0 0 0 0 rgba(46,204,113,.6);animation:pulse 2s infinite}
  .live .dot.dead{background:var(--critical);animation:none;box-shadow:none}
  .ctrl-btn{font:inherit;font-size:12px;color:var(--ink-2);background:var(--surface);border:1px solid var(--border);padding:7px 16px;border-radius:999px;cursor:pointer;transition:all .2s}
  .ctrl-btn:hover{color:var(--ink);border-color:var(--border-2);background:var(--surface-2)}
  .lang-btn{font-weight:600;letter-spacing:.04em;color:var(--blue);border-color:rgba(74,158,255,.3)}
  .lang-btn:hover{background:rgba(74,158,255,.08)!important;border-color:rgba(74,158,255,.5)!important;color:var(--blue)!important}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(46,204,113,.55)}70%{box-shadow:0 0 0 6px rgba(46,204,113,0)}100%{box-shadow:0 0 0 0 rgba(46,204,113,0)}}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:14px}
  .legend{display:flex;gap:20px;padding:14px 20px;margin-bottom:20px;flex-wrap:wrap;align-items:center}
  .legend .item{display:flex;align-items:center;gap:8px;font-size:13px}
  .legend .role{width:8px;height:8px;border-radius:50%;flex:none}
  .legend .role.attacker{background:var(--red);box-shadow:0 0 8px rgba(255,107,107,.5)}
  .legend .role.victim{background:var(--yellow);box-shadow:0 0 8px rgba(245,166,35,.5)}
  .legend .role.monitor{background:var(--blue);box-shadow:0 0 8px rgba(74,158,255,.5)}
  .legend .label{color:var(--muted);font-size:11px;margin-right:2px}
  .legend .ip{font-variant-numeric:tabular-nums;color:var(--ink);font-weight:600}
  .legend .note{color:var(--muted);font-size:11.5px;margin-left:auto}
  .progress-card{padding:18px 20px;margin-bottom:20px}
  .progress-top{display:flex;justify-content:space-between;align-items:baseline;font-size:13px;color:var(--ink-2);margin-bottom:10px;gap:12px;flex-wrap:wrap}
  .progress-top b{color:var(--ink);font-variant-numeric:tabular-nums;font-size:15px}
  .bar-track{background:var(--surface-3);border-radius:999px;height:6px;overflow:hidden}
  .bar-fill{background:linear-gradient(90deg,#1a5fa8,var(--blue));height:100%;width:0%;transition:width .5s ease;border-radius:999px;box-shadow:0 0 10px rgba(74,158,255,.4)}
  .last-flow{color:var(--muted);font-size:12px;margin-top:10px;font-variant-numeric:tabular-nums;display:flex;align-items:center;gap:6px}
  .last-flow b{color:var(--ink-2);font-weight:500}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:20px}
  .stat{padding:18px 20px;position:relative;overflow:hidden}
  .stat::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;border-radius:14px 14px 0 0}
  .stat.windows::before{background:linear-gradient(90deg,var(--blue),transparent)}
  .stat.attack-stat::before{background:linear-gradient(90deg,var(--critical),transparent)}
  .stat.benign-stat::before{background:linear-gradient(90deg,var(--good),transparent)}
  .stat.infer-stat::before{background:linear-gradient(90deg,var(--purple),transparent)}
  .stat.rate-stat::before{background:linear-gradient(90deg,var(--cyan),transparent)}
  .stat-label{font-size:11px;color:var(--muted);font-weight:500;text-transform:uppercase;letter-spacing:.06em;margin-bottom:10px}
  .stat .num{font-size:32px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1;letter-spacing:-.02em}
  .stat .unit{font-size:13px;font-weight:400;color:var(--muted);margin-left:3px}
  .stat.windows .num{color:var(--blue)}.stat.attack-stat .num{color:var(--critical)}
  .stat.benign-stat .num{color:var(--good)}.stat.infer-stat .num{color:var(--purple)}.stat.rate-stat .num{color:var(--cyan)}
  .panels{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:18px;margin-bottom:18px}
  .panel-head{display:flex;justify-content:space-between;align-items:center;padding:16px 20px 14px;border-bottom:1px solid var(--border)}
  .panel-head h3{font-size:13px;font-weight:600;color:var(--ink)}
  .panel-head .count{font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
  .table-scroll{overflow-x:auto;max-height:380px;overflow-y:auto}
  table{width:100%;border-collapse:collapse}
  th,td{text-align:left;padding:9px 20px;font-size:12.5px;white-space:nowrap;font-variant-numeric:tabular-nums}
  th{color:var(--muted);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;position:sticky;top:0;background:var(--surface);border-bottom:1px solid var(--border)}
  tbody tr{border-top:1px solid rgba(255,255,255,.04);transition:background .15s}
  tbody tr:hover{background:var(--surface-2)}
  tbody tr.new-row{animation:flash 1.8s ease-out}
  @keyframes flash{from{background:rgba(255,68,68,.15)}to{background:transparent}}
  .src{color:var(--ink-2)}.src.is-attacker{color:var(--red);font-weight:600}.dst{color:var(--muted)}
  .badge{display:inline-flex;align-items:center;gap:5px;padding:3px 8px;border-radius:999px;font-size:11px;font-weight:600}
  .badge .dot{width:5px;height:5px;border-radius:50%;flex:none}
  .badge.attack{color:var(--critical);background:rgba(255,68,68,.12);border:1px solid rgba(255,68,68,.2)}
  .badge.attack .dot{background:var(--critical)}
  .badge.benign{color:var(--good);background:rgba(46,204,113,.10);border:1px solid rgba(46,204,113,.15)}
  .badge.benign .dot{background:var(--good)}
  .proto-badge{display:inline-flex;padding:1px 6px;border-radius:4px;font-size:10px;font-weight:700;letter-spacing:.04em}
  .proto-badge.tcp{color:var(--blue);background:rgba(74,158,255,.12)}
  .proto-badge.udp{color:var(--yellow);background:rgba(245,166,35,.12)}
  .proto-badge.icmp{color:var(--cyan);background:rgba(34,211,238,.12)}
  .proto-badge.other{color:var(--muted);background:var(--surface-3)}
  .empty{color:var(--muted);font-size:12.5px;padding:28px 20px;text-align:center}
  .bottom-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:18px}
  .port-list{padding:16px 20px 20px}
  .port-item{display:flex;align-items:center;gap:12px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.04)}
  .port-item:last-child{border-bottom:none}
  .port-label{font-size:12.5px;font-variant-numeric:tabular-nums;color:var(--ink-2);min-width:110px}
  .port-bar-track{flex:1;height:5px;background:var(--surface-3);border-radius:999px;overflow:hidden}
  .port-bar-fill{height:100%;background:linear-gradient(90deg,#8b1a1a,var(--critical));border-radius:999px;transition:width .4s ease}
  .port-count{font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums;min-width:30px;text-align:right}
  .port-known{font-size:10.5px;color:var(--muted)}
  .trend-wrap{padding:16px 20px 20px}
  ::-webkit-scrollbar{width:5px;height:5px}
  ::-webkit-scrollbar-track{background:transparent}
  ::-webkit-scrollbar-thumb{background:var(--surface-3);border-radius:999px}
</style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="brand-icon">&#128269;</div>
      <div>
        <h1>GraphSAGE <span class="accent">NIDS</span> &mdash; <span data-i18n="title"></span></h1>
        <div class="sub">Zeek conn.log &rarr; NetFlow V2 &rarr; E-GraphSAGE (nf-cse-cic-ids2018-v2)</div>
      </div>
    </div>
    <div class="header-right">
      <button id="theme-btn" class="ctrl-btn" title="Toggle light/dark mode">&#127769; Dark</button>
      <button id="lang-btn" class="ctrl-btn lang-btn" title="Switch language">&#127760; EN</button>
      <div class="live"><span class="dot" id="live-dot"></span><span id="live-text" data-i18n="connecting"></span></div>
      <button id="reset-btn" class="ctrl-btn" data-i18n="reset"></button>
    </div>
  </header>

  <div class="card legend">
    <div class="item"><span class="role attacker"></span><span class="label">Attacker</span><span class="ip">192.168.207.194</span></div>
    <div class="item"><span class="role victim"></span><span class="label">Victim</span><span class="ip">192.168.207.199</span></div>
    <div class="item"><span class="role monitor"></span><span class="label">Monitor</span><span class="ip">192.168.207.200</span></div>
    <div class="note" data-i18n="legend_note"></div>
  </div>

  <div class="card progress-card">
    <div class="progress-top">
      <span><span data-i18n="total_flows"></span>: <b id="total-flows-num">0</b></span>
      <span><b id="flows-remaining">&mdash;</b> <span data-i18n="flows_until"></span></span>
    </div>
    <div class="bar-track"><div class="bar-fill" id="bar"></div></div>
    <div class="last-flow" id="last-flow">&nbsp;</div>
  </div>

  <div class="stats">
    <div class="card stat windows"><div class="stat-label" data-i18n="windows_processed"></div><div class="num" id="total-windows">0</div></div>
    <div class="card stat attack-stat"><div class="stat-label" data-i18n="attack_flows"></div><div class="num" id="total-attack">0</div></div>
    <div class="card stat benign-stat"><div class="stat-label" data-i18n="benign_flows"></div><div class="num" id="total-benign">0</div></div>
    <div class="card stat infer-stat"><div class="stat-label" data-i18n="infer_time"></div><div class="num" id="infer-ms">&mdash;<span class="unit">ms</span></div></div>
    <div class="card stat rate-stat"><div class="stat-label" data-i18n="attack_rate"></div><div class="num" id="attack-rate">0<span class="unit">%</span></div></div>
  </div>

  <div class="panels">
    <div class="card">
      <div class="panel-head">
        <h3 data-i18n="recent_traffic"></h3>
        <span class="count" data-i18n="recent_sub"></span>
      </div>
      <div class="table-scroll">
        <table>
          <thead><tr><th data-i18n="th_time"></th><th data-i18n="th_src"></th><th data-i18n="th_dst"></th><th data-i18n="th_proto"></th><th data-i18n="th_result"></th></tr></thead>
          <tbody id="recent-body"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="panel-head">
        <h3 data-i18n="attack_alerts"></h3>
        <span class="count" id="attack-count"></span>
      </div>
      <div class="table-scroll">
        <table>
          <thead><tr><th data-i18n="th_time"></th><th data-i18n="th_src_attacker"></th><th data-i18n="th_dst_victim"></th><th data-i18n="th_proto"></th><th data-i18n="th_confidence"></th></tr></thead>
          <tbody id="attack-body"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="bottom-row">
    <div class="card">
      <div class="panel-head"><h3 data-i18n="top_ports"></h3><span class="count" data-i18n="last_window"></span></div>
      <div class="port-list" id="port-list"></div>
    </div>
    <div class="card">
      <div class="panel-head"><h3 data-i18n="attack_trend"></h3><span class="count" id="trend-sub"></span></div>
      <div class="trend-wrap"><canvas id="trend-canvas"></canvas></div>
    </div>
    <div class="card">
      <div class="panel-head"><h3 data-i18n="proto_dist"></h3><span class="count" data-i18n="last_window"></span></div>
      <div class="port-list" id="proto-list"></div>
    </div>
  </div>

<script>
  const ATTACKER_IP = "192.168.207.194";
  const KNOWN_PORTS = {"22":"SSH","80":"HTTP","443":"HTTPS","21":"FTP","3306":"MySQL","8080":"HTTP-Alt","3389":"RDP","23":"Telnet","25":"SMTP"};
  let totalWindows=0,totalAttack=0,totalBenign=0,attackAlerts=0;
  const trendData=[];

  // ── i18n ──────────────────────────────────────────────────────────────────
  const I18N = {
    vi: {
      title:"Gi\u00e1m s\u00e1t t\u1ea5n c\u00f4ng real-time",
      connecting:"\u0110ang k\u1ebft n\u1ed1i...",live:"Live",disconnected:"M\u1ea5t k\u1ebft n\u1ed1i",
      reset:"\u21BB Reset hi\u1ec3n th\u1ecb",
      legend_note:"Traffic t\u1edbi c\u1ed5ng :8000 (trang n\u00e0y) \u0111\u00e3 \u0111\u01b0\u1ee3c lo\u1ea1i kh\u1ecfi ph\u00e2n t\u00edch",
      total_flows:"T\u1ed5ng flow \u0111\u00e3 nh\u1eadn",flows_until:"flow n\u1eefa t\u1edbi c\u1eeda s\u1ed5 ti\u1ebfp theo",
      latest_flow:"Flow m\u1edbi nh\u1ea5t",
      windows_processed:"C\u1eeda s\u1ed5 \u0111\u00e3 x\u1eed l\u00fd",attack_flows:"Flow Attack",benign_flows:"Flow Benign",
      infer_time:"Th\u1eddi gian suy lu\u1eadn AI",attack_rate:"T\u1ec9 l\u1ec7 Attack",
      recent_traffic:"Traffic g\u1ea7n nh\u1ea5t",recent_sub:"m\u1eabu c\u1eeda s\u1ed5 v\u1eeba x\u1eed l\u00fd",
      th_time:"Gi\u1edd",th_src:"Ngu\u1ed3n",th_dst:"\u0110\u00edch",th_proto:"Proto",th_result:"K\u1ebft qu\u1ea3",
      waiting_first:"\u0110ang ch\u1edd c\u1eeda s\u1ed5 \u0111\u1ea7u ti\u00ean\u2026",
      attack_alerts:"C\u1ea3nh b\u00e1o Attack",alerts:"c\u1ea3nh b\u00e1o",
      th_src_attacker:"Ngu\u1ed3n (Attacker)",th_dst_victim:"\u0110\u00edch (Victim)",th_confidence:"X\u00e1c su\u1ea5t",
      no_alerts:"Ch\u01b0a c\u00f3 c\u1ea3nh b\u00e1o n\u00e0o",
      top_ports:"Top C\u1ed5ng b\u1ecb t\u1ea5n c\u00f4ng",last_window:"c\u1eeda s\u1ed5 v\u1eeba x\u1eed l\u00fd",
      attack_trend:"Xu h\u01b0\u1edbng Attack (50 c\u1eeda s\u1ed5)",trend_waiting:"\u0111ang ch\u1edd...",
      proto_dist:"Ph\u00e2n b\u1ed5 Giao th\u1ee9c",no_data:"Ch\u01b0a c\u00f3 d\u1eef li\u1ec7u",
      waiting_canvas:"\u0110ang ch\u1edd d\u1eef li\u1ec7u...",waiting_next:"\u0110ang ch\u1edd c\u1eeda s\u1ed5 ti\u1ebfp theo\u2026",
      recent_windows:"c\u1eeda s\u1ed5 g\u1ea7n nh\u1ea5t",
    },
    en: {
      title:"Real-time Attack Monitor",
      connecting:"Connecting...",live:"Live",disconnected:"Disconnected",
      reset:"\u21BB Reset Display",
      legend_note:"Traffic to port :8000 (this page) is excluded from analysis",
      total_flows:"Total flows received",flows_until:"flows until next window",
      latest_flow:"Latest flow",
      windows_processed:"Windows Processed",attack_flows:"Attack Flows",benign_flows:"Benign Flows",
      infer_time:"AI Inference Time",attack_rate:"Attack Rate",
      recent_traffic:"Recent Traffic",recent_sub:"sample from last window",
      th_time:"Time",th_src:"Source",th_dst:"Destination",th_proto:"Proto",th_result:"Result",
      waiting_first:"Waiting for first window\u2026",
      attack_alerts:"Attack Alerts",alerts:"alerts",
      th_src_attacker:"Source (Attacker)",th_dst_victim:"Destination (Victim)",th_confidence:"Confidence",
      no_alerts:"No alerts yet",
      top_ports:"Top Targeted Ports",last_window:"last window",
      attack_trend:"Attack Trend (50 Windows)",trend_waiting:"waiting...",
      proto_dist:"Protocol Distribution",no_data:"No data yet",
      waiting_canvas:"Waiting for data...",waiting_next:"Waiting for next window\u2026",
      recent_windows:"recent windows",
    }
  };

  let currentLang = localStorage.getItem('nids-lang') || 'vi';
  function t(key){return (I18N[currentLang]||I18N.vi)[key]||key;}

  function applyLang(){
    document.getElementById('html-root').lang = currentLang;
    document.querySelectorAll('[data-i18n]').forEach(el=>{
      el.textContent = t(el.getAttribute('data-i18n'));
    });
    document.getElementById('lang-btn').textContent = currentLang==='vi' ? '🌐 EN' : '🌐 VI';
    // refresh dynamic empty-state placeholders
    const aBody=document.getElementById('attack-body');
    if(aBody.querySelector('.empty')) aBody.innerHTML=`<tr><td class="empty" colspan="5">${t('no_alerts')}</td></tr>`;
    const rBody=document.getElementById('recent-body');
    if(rBody.querySelector('.empty')) rBody.innerHTML=`<tr><td class="empty" colspan="5">${t('waiting_first')}</td></tr>`;
    const pList=document.getElementById('port-list');
    if(pList.querySelector('.empty')) pList.innerHTML=`<div class="empty">${t('no_data')}</div>`;
    const prList=document.getElementById('proto-list');
    if(prList.querySelector('.empty')) prList.innerHTML=`<div class="empty">${t('no_data')}</div>`;
    document.getElementById('attack-count').textContent=`${attackAlerts.toLocaleString()} ${t('alerts')}`;
    document.getElementById('trend-sub').textContent=`${trendData.length} ${t('recent_windows')}`;
    drawTrend();
  }

  document.getElementById('lang-btn').addEventListener('click',()=>{
    currentLang = currentLang==='vi' ? 'en' : 'vi';
    localStorage.setItem('nids-lang', currentLang);
    applyLang();
  });

  // ── Theme Switcher ────────────────────────────────────────────────────────
  let currentTheme = localStorage.getItem('nids-theme') || 'dark';
  function applyTheme(){
    document.documentElement.setAttribute('data-theme', currentTheme);
    const themeBtn = document.getElementById('theme-btn');
    if (themeBtn) {
      themeBtn.textContent = currentTheme === 'dark' ? '🌙 Dark' : '☀️ Light';
    }
    drawTrend();
  }

  document.getElementById('theme-btn').addEventListener('click',()=>{
    currentTheme = currentTheme==='dark' ? 'light' : 'dark';
    localStorage.setItem('nids-theme', currentTheme);
    applyTheme();
  });

  // ── WebSocket ──────────────────────────────────────────────────────────────
  const ws=new WebSocket(`ws://${location.host}/ws`);

  function fmtTime(ts){return new Date(parseFloat(ts)*1000).toLocaleTimeString('en-US',{hour12:false});}
  function srcCell(ip,port){const cls=ip===ATTACKER_IP?' class="src is-attacker"':' class="src"';return `<td${cls}>${ip}:${port}</td>`;}
  function badge(a){return a?`<span class="badge attack"><span class="dot"></span>Attack</span>`:`<span class="badge benign"><span class="dot"></span>Benign</span>`;}
  function protoBadge(p){const s=(p||'?').toString().toUpperCase();const c=s==='TCP'?'tcp':s==='UDP'?'udp':s.startsWith('ICMP')?'icmp':'other';return `<span class="proto-badge ${c}">${s}</span>`;}
  function getProtoName(n){return {"6":"TCP","17":"UDP","1":"ICMP","58":"ICMPv6"}[String(n)]||`P${n}`;}

  ws.onopen=()=>{
    document.getElementById("live-text").textContent=t('live');
    document.getElementById("live-text").removeAttribute('data-i18n');
  };
  ws.onclose=()=>{
    document.getElementById("live-text").textContent=t('disconnected');
    document.getElementById("live-dot").className="dot dead";
  };

  document.getElementById("reset-btn").onclick=()=>{
    totalWindows=totalAttack=totalBenign=attackAlerts=0;trendData.length=0;
    ["total-windows","total-attack","total-benign"].forEach(id=>document.getElementById(id).textContent="0");
    document.getElementById("infer-ms").innerHTML="&mdash;<span class='unit'>ms</span>";
    document.getElementById("attack-rate").innerHTML="0<span class='unit'>%</span>";
    document.getElementById("attack-count").textContent=`0 ${t('alerts')}`;
    document.getElementById("attack-body").innerHTML=`<tr><td class="empty" colspan="5">${t('no_alerts')}</td></tr>`;
    document.getElementById("recent-body").innerHTML=`<tr><td class="empty" colspan="5">${t('waiting_next')}</td></tr>`;
    document.getElementById("port-list").innerHTML=`<div class="empty">${t('no_data')}</div>`;
    document.getElementById("proto-list").innerHTML=`<div class="empty">${t('no_data')}</div>`;
    drawTrend();
  };

  ws.onmessage=(event)=>{
    const msg=JSON.parse(event.data);
    if(msg.type==="progress"){
      const pct=100*(msg.window_size-msg.flows_until_next_window)/msg.window_size;
      document.getElementById("bar").style.width=Math.max(0,Math.min(100,pct))+"%";
      document.getElementById("total-flows-num").textContent=msg.total_flows.toLocaleString();
      document.getElementById("flows-remaining").textContent=msg.flows_until_next_window.toLocaleString();
      if(msg.last_flow){
        document.getElementById("last-flow").innerHTML=
          `${t('latest_flow')}: <b>${msg.last_flow.src}</b> &rarr; <b>${msg.last_flow.dst}</b> &middot; ${protoBadge(msg.last_flow.proto)}`;
      }
    } else if(msg.type==="window_result"){
      totalWindows++;totalAttack+=msg.num_attack;totalBenign+=msg.num_benign;attackAlerts+=msg.attacks.length;
      const total=totalAttack+totalBenign;
      const rate=total>0?(totalAttack/total*100).toFixed(1):0;
      document.getElementById("total-windows").textContent=totalWindows.toLocaleString();
      document.getElementById("total-attack").textContent=totalAttack.toLocaleString();
      document.getElementById("total-benign").textContent=totalBenign.toLocaleString();
      document.getElementById("attack-count").textContent=`${attackAlerts.toLocaleString()} ${t('alerts')}`;
      document.getElementById("attack-rate").innerHTML=`${rate}<span class='unit'>%</span>`;
      if(msg.infer_ms!=null)document.getElementById("infer-ms").innerHTML=`${msg.infer_ms.toFixed(1)}<span class='unit'>ms</span>`;

      trendData.push({attack:msg.num_attack,benign:msg.num_benign});
      if(trendData.length>50)trendData.shift();
      drawTrend();
      document.getElementById("trend-sub").textContent=`${trendData.length} ${t('recent_windows')}`;

      const aBody=document.getElementById("attack-body");
      if(msg.attacks.length&&aBody.querySelector(".empty"))aBody.innerHTML="";
      for(const a of msg.attacks){
        const tr=document.createElement("tr");tr.className="new-row";
        const pr=a.PROTOCOL?getProtoName(a.PROTOCOL):'?';
        tr.innerHTML=`<td>${fmtTime(a.ts)}</td>${srcCell(a.IPV4_SRC_ADDR,a.L4_SRC_PORT)}<td class="dst">${a.IPV4_DST_ADDR}:${a.L4_DST_PORT}</td><td>${protoBadge(pr)}</td><td style="color:var(--critical);font-weight:600">${(a.pred_proba*100).toFixed(1)}%</td>`;
        aBody.prepend(tr);
      }
      while(aBody.rows.length>40)aBody.deleteRow(-1);

      const rBody=document.getElementById("recent-body");rBody.innerHTML="";
      for(const r of msg.recent.slice().reverse()){
        const tr=document.createElement("tr");
        const pr=r.PROTOCOL?getProtoName(r.PROTOCOL):'?';
        tr.innerHTML=`<td>${fmtTime(r.ts)}</td>${srcCell(r.IPV4_SRC_ADDR,r.L4_SRC_PORT)}<td class="dst">${r.IPV4_DST_ADDR}:${r.L4_DST_PORT}</td><td>${protoBadge(pr)}</td><td>${badge(r.pred_label===1)}</td>`;
        rBody.appendChild(tr);
      }
      if(msg.top_ports&&Object.keys(msg.top_ports).length>0)renderTopPorts(msg.top_ports);
      if(msg.proto_dist&&Object.keys(msg.proto_dist).length>0)renderProtoDist(msg.proto_dist);
    }
  };

  function renderTopPorts(ports){
    const list=document.getElementById("port-list");
    const entries=Object.entries(ports).sort((a,b)=>b[1]-a[1]);
    const max=entries[0]?.[1]||1;
    list.innerHTML=entries.map(([port,cnt])=>{
      const known=KNOWN_PORTS[port]?`<span class="port-known">(${KNOWN_PORTS[port]})</span>`:'';
      return `<div class="port-item"><div class="port-label">Port ${port} ${known}</div><div class="port-bar-track"><div class="port-bar-fill" style="width:${(cnt/max*100).toFixed(0)}%"></div></div><div class="port-count">${cnt}</div></div>`;
    }).join('');
  }

  function renderProtoDist(dist){
    const list=document.getElementById("proto-list");
    const total=Object.values(dist).reduce((a,b)=>a+b,0)||1;
    const colors={"TCP":"var(--blue)","UDP":"var(--yellow)","ICMP":"var(--cyan)","ICMPv6":"var(--cyan)"};
    list.innerHTML=Object.entries(dist).sort((a,b)=>b[1]-a[1]).map(([proto,cnt])=>{
      const pct=(cnt/total*100).toFixed(1);const color=colors[proto]||"var(--muted)";
      return `<div class="port-item"><div class="port-label" style="color:${color};font-weight:600">${proto}</div><div class="port-bar-track"><div class="port-bar-fill" style="width:${pct}%;background:${color}"></div></div><div class="port-count">${pct}%</div></div>`;
    }).join('');
  }

  function drawTrend(){
    const canvas=document.getElementById("trend-canvas");
    const wrap=canvas.parentElement;
    canvas.width=wrap.clientWidth||400;canvas.height=120;
    const ctx=canvas.getContext("2d");ctx.clearRect(0,0,canvas.width,canvas.height);
    const isLight = currentTheme === 'light';
    const gridColor = isLight ? "rgba(0,0,0,.06)" : "rgba(255,255,255,.05)";
    const textColor = isLight ? "rgba(0,0,0,.5)" : "rgba(255,255,255,.25)";
    const legendColor = isLight ? "rgba(0,0,0,.7)" : "rgba(255,255,255,.5)";

    if(trendData.length<2){
      ctx.fillStyle=textColor;ctx.font="12px Inter,system-ui";ctx.textAlign="center";
      ctx.fillText(t('waiting_canvas'),canvas.width/2,60);return;
    }
    const W=canvas.width,H=canvas.height,pad={t:10,b:24,l:8,r:90};
    const maxVal=Math.max(...trendData.map(d=>d.attack+d.benign),1);
    const xStep=(W-pad.l-pad.r)/(trendData.length-1);
    const px=i=>pad.l+i*xStep,py=v=>pad.t+(H-pad.t-pad.b)*(1-v/maxVal);
    ctx.strokeStyle=gridColor;ctx.lineWidth=1;
    for(let g=0;g<=3;g++){const y=pad.t+(H-pad.t-pad.b)*g/3;ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(W-pad.r,y);ctx.stroke();}
    ctx.beginPath();ctx.moveTo(px(0),py(0));trendData.forEach((d,i)=>ctx.lineTo(px(i),py(d.benign)));ctx.lineTo(px(trendData.length-1),py(0));ctx.closePath();
    const gbg=ctx.createLinearGradient(0,pad.t,0,H-pad.b);gbg.addColorStop(0,"rgba(46,204,113,.25)");gbg.addColorStop(1,"rgba(46,204,113,.02)");
    ctx.fillStyle=gbg;ctx.fill();
    ctx.beginPath();trendData.forEach((d,i)=>i===0?ctx.moveTo(px(i),py(d.benign)):ctx.lineTo(px(i),py(d.benign)));
    ctx.strokeStyle="rgba(46,204,113,.7)";ctx.lineWidth=1.5;ctx.stroke();
    ctx.beginPath();ctx.moveTo(px(0),py(0));trendData.forEach((d,i)=>ctx.lineTo(px(i),py(d.attack)));ctx.lineTo(px(trendData.length-1),py(0));ctx.closePath();
    const gat=ctx.createLinearGradient(0,pad.t,0,H-pad.b);gat.addColorStop(0,"rgba(255,68,68,.35)");gat.addColorStop(1,"rgba(255,68,68,.02)");
    ctx.fillStyle=gat;ctx.fill();
    ctx.beginPath();trendData.forEach((d,i)=>i===0?ctx.moveTo(px(i),py(d.attack)):ctx.lineTo(px(i),py(d.attack)));
    ctx.strokeStyle="rgba(255,68,68,.9)";ctx.lineWidth=2;ctx.shadowColor="rgba(255,68,68,.5)";ctx.shadowBlur=6;ctx.stroke();ctx.shadowBlur=0;
    ctx.fillStyle=textColor;ctx.font="10px Inter,system-ui";ctx.textAlign="center";
    const step=Math.max(1,Math.floor(trendData.length/5));
    for(let i=0;i<trendData.length;i+=step)ctx.fillText(`W${totalWindows-trendData.length+i+1}`,px(i),H-6);
    ctx.textAlign="left";
    ctx.fillStyle="rgba(255,68,68,.9)";ctx.fillRect(W-82,8,10,3);ctx.fillStyle=legendColor;ctx.fillText("Attack",W-68,13);
    ctx.fillStyle="rgba(46,204,113,.8)";ctx.fillRect(W-82,20,10,3);ctx.fillStyle=legendColor;ctx.fillText("Benign",W-68,25);
  }

  window.addEventListener('resize',drawTrend);
  // initialise
  applyTheme();
  applyLang();
  drawTrend();
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return _INDEX_HTML
