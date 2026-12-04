#!/usr/bin/env python3
"""CLAD legitimate-client workload and service monitor.

Sends HTTP GET requests to the protected service at a fixed offered rate over a pool of
persistent HTTP/1.1 keep-alive connections (WORKERS connections, each paced at RPS/WORKERS).
A connection is re-opened after a timeout or error. Every request is logged to stdout as
    REQ,<send_epoch>,<latency_ms|nan>,<outcome>      outcome: ok | http_<code> | timeout | error
Every WINDOW_S seconds a service summary is pushed to the CLAD controller (SLO signal):
    {window_end, offered, ok, slo_viol_frac, p95_ms}
SLO per request: success (HTTP 200) within SLO_LATENCY_MS.
"""
import asyncio, json, math, os, time, urllib.request

TARGET   = os.environ.get("TARGET_HOST", "victim-svc")
PORT     = int(os.environ.get("TARGET_PORT", "80"))
RPS      = float(os.environ.get("RPS", "50"))
TIMEOUT  = float(os.environ.get("TIMEOUT_S", "2.0"))
SLO_MS   = float(os.environ.get("SLO_LATENCY_MS", "200"))
WINDOW_S = float(os.environ.get("WINDOW_S", "5"))
PUSH_URL = os.environ.get("PUSH_URL", "")          # e.g. http://10.10.6.231:8800/api/controller/service

window = []   # (latency_ms or None, ok_bool)

WORKERS  = int(os.environ.get("WORKERS", "10"))

async def read_response(r):
    head = await r.readuntil(b"\r\n\r\n")
    code = head[9:12].decode(errors="replace")
    length = 0
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":")[1])
    if length:
        await r.readexactly(length)
    return code

async def worker(idx):
    period = WORKERS / RPS
    nxt = time.time() + idx * (1.0 / RPS)
    conn = None
    while True:
        await asyncio.sleep(max(0.0, nxt - time.time()))
        nxt += period
        t0 = time.time()
        outcome, lat = "error", None
        try:
            if conn is None:
                conn = await asyncio.wait_for(asyncio.open_connection(TARGET, PORT), TIMEOUT)
            r, w = conn
            w.write(f"GET / HTTP/1.1\r\nHost: {TARGET}\r\n\r\n".encode())
            await w.drain()
            code = await asyncio.wait_for(read_response(r), max(0.01, TIMEOUT - (time.time() - t0)))
            lat = (time.time() - t0) * 1000
            outcome = "ok" if code == "200" else f"http_{code}"
        except asyncio.TimeoutError:
            outcome = "timeout"
        except Exception:
            outcome = "error"
        if outcome in ("timeout", "error") and conn is not None:
            try: conn[1].close()
            except Exception: pass
            conn = None
        ok = outcome == "ok"
        print(f"REQ,{t0:.6f},{lat if lat is not None else float('nan'):.3f},{outcome}", flush=True)
        window.append((lat if ok else None, ok and lat is not None and lat <= SLO_MS))

def p95(xs):
    if not xs: return None
    xs = sorted(xs); return xs[min(len(xs) - 1, math.ceil(0.95 * len(xs)) - 1)]

def push(summary):
    if not PUSH_URL: return
    try:
        req = urllib.request.Request(PUSH_URL, data=json.dumps(summary).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=1.0).read()
    except Exception:
        pass

async def reporter():
    loop = asyncio.get_running_loop()
    while True:
        await asyncio.sleep(WINDOW_S)
        items = window[:]; window.clear()
        lats = [l for l, _ in items if l is not None]
        n = len(items)
        s = {"window_end": time.time(), "offered": n, "ok": len(lats),
             "slo_viol_frac": (1 - sum(1 for _, g in items if g) / n) if n else None,
             "p95_ms": p95(lats)}
        print("WIN," + json.dumps(s), flush=True)
        await loop.run_in_executor(None, push, s)

async def main():
    asyncio.create_task(reporter())
    await asyncio.gather(*(worker(i) for i in range(WORKERS)))

asyncio.run(main())
