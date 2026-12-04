#!/usr/bin/env python3
"""
CLAD experiment runner (one run of one configuration C1..C5).

Workload schedule (seconds from run start, identical for every configuration):
    0   - 420  legitimate client: 50 req/s over keep-alive connections (always on)
    25  - 30   benign flash crowd: burst of short-lived client connections (no attack)
    60  - 210  persistent reflected-LDAP flood (hping3, UDP sport 389, 1200 B payload)
    210 - 330  pulsed attack: 4 x (15 s on, 15 s off)
    330 - 420  benign only (decay / recovery)

Raw outputs in results/<run_id>/:
    meta.json              configuration, schedule actually executed, clock offsets
    client_requests.csv    one row per legitimate request (builder clock)
    client_windows.csv     5 s service-monitor windows pushed to the controller
    counters.csv           1 s samples: attacker eth0 tx packets (ingress), victim UDP NoPorts (service)
    controller.jsonl       every controller window / request / ack (backend clock)

Usage: run_experiment.py <profile C1..C5> <run_index>
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
BACKEND = "http://localhost:8800"
KUBECTL = ["docker", "exec", "-i", "clad-backend", "kubectl", "--context", "k3s-builder", "-n", "onap-cnf"]
BUILDER = "dis@10.10.6.232"
def _builder_pass():
    """SSH password for the edge node: $BUILDER_PASS or ~/.clad_builder_pass (never stored in the repo)."""
    if os.environ.get("BUILDER_PASS"):
        return os.environ["BUILDER_PASS"]
    with open(os.path.expanduser("~/.clad_builder_pass")) as f:
        return f.read().strip()


SSH_ENV = dict(os.environ, SSHPASS=_builder_pass())
SSH = ["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=no", BUILDER]
DATA_DIR = os.path.join(os.path.dirname(ROOT), "src", "backend", "data", "experiments")

DURATION = 420
FLASH = (25, 5)
ATTACKS = [(60, 150)] + [(210 + 30 * i, 15) for i in range(4)]
LINK = ("20mbit", "100ms")
HPING = "hping3 --udp -s 389 -k -p 40000 -d 1200 --flood {ip}"


def kubectl(*args, timeout=60, check=True):
    p = subprocess.run(KUBECTL + list(args), capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {p.stderr.strip()[:300]}")
    return p.stdout


def api(path, body=None, timeout=180):
    data = json.dumps(body).encode() if body is not None else (b"" if path != "/api/controller/state" else None)
    req = urllib.request.Request(BACKEND + path, data=data, headers={"Content-Type": "application/json"},
                                 method="GET" if data is None else "POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def ssh_sudo(script_args):
    cmd = SSH + [f'printf "%s\\n" "$SSHPASS_IN" | sudo -S -p "" {script_args}']
    env = dict(SSH_ENV)
    cmd[-1] = cmd[-1].replace("$SSHPASS_IN", env["SSHPASS"])
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)


def clock_offset():
    """builder_clock - local_clock (seconds), from the midpoint of an SSH round trip."""
    t0 = time.time()
    out = subprocess.run(SSH + ["date +%s.%N"], capture_output=True, text=True, env=SSH_ENV, timeout=30).stdout
    t1 = time.time()
    return float(out.strip()) - (t0 + t1) / 2, t1 - t0


def victim():
    out = kubectl("get", "pod", "-l", "app=victim", "-o",
                  r'jsonpath={range .items[*]}{.metadata.deletionTimestamp}|{.metadata.name}|{.status.podIP}{"\n"}{end}')
    for line in out.splitlines():
        deleting, name, ip = line.split("|")
        if not deleting and ip:
            idx = kubectl("exec", name, "-c", "nginx", "--", "cat", "/sys/class/net/eth0/iflink").strip()
            return name, ip, idx
    raise RuntimeError("no running victim pod")


class Stream(threading.Thread):
    """Runs a long-lived command and stamps every output line with the local receive time."""

    def __init__(self, cmd, path, prefix=None):
        super().__init__(daemon=True)
        self.cmd, self.path, self.prefix = cmd, path, prefix
        self.proc = None

    def run(self):
        with open(self.path, "w") as f:
            self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in self.proc.stdout:
                if self.prefix and not line.startswith(self.prefix):
                    continue
                f.write(f"{time.time():.6f},{line.rstrip()}\n")
                f.flush()

    def stop(self):
        if self.proc:
            self.proc.terminate()


def main():
    profile, run_idx = sys.argv[1], int(sys.argv[2])
    run_id = f"{profile}_r{run_idx}_{time.strftime('%Y%m%dT%H%M%S')}"
    out = os.path.join(ROOT, "results", run_id)
    os.makedirs(out)
    log = lambda m: print(f"[{run_id} {time.strftime('%H:%M:%S')}] {m}", flush=True)

    # ── clean start ──────────────────────────────────────────────────────────
    try:
        api("/api/controller/stop")
    except Exception:
        pass
    log(f"teardown {api('/api/controller/teardown')}")
    vpod, vip, vidx = victim()
    sh = subprocess.run(["sshpass", "-e", "scp", "-o", "StrictHostKeyChecking=no",
                         os.path.join(ROOT, "shape_victim.sh"), f"{BUILDER}:/tmp/clad_shape_victim.sh"],
                        env=SSH_ENV, capture_output=True, text=True)
    shaped = ssh_sudo(f"sh /tmp/clad_shape_victim.sh {vidx} {LINK[0]} {LINK[1]}")
    log(f"victim {vpod} {vip} ifindex={vidx}; {shaped.stdout.strip() or shaped.stderr.strip()}")
    kubectl("exec", "deploy/attacker", "--", "sh", "-c", "pkill hping3 || true", check=False)
    client_pod = kubectl("get", "pod", "-l", "app=clad-client", "-o",
                         r'jsonpath={.items[?(@.status.phase=="Running")].metadata.name}').split()[0]

    warm = None
    if profile == "C5":
        warm = api(f"/api/controller/warm-standby?target_ip={vip}")
        log(f"warm-standby {warm}")
        if not warm.get("ready"):
            raise RuntimeError("warm-standby CNF not ready")

    off_before, rtt_before = clock_offset()
    cfg = api("/api/controller/config", {"run_id": run_id, "profile": profile, "target_ip": vip})

    # ── samplers ─────────────────────────────────────────────────────────────
    streams = [
        Stream(KUBECTL + ["logs", "-f", client_pod, "--since=1s"], os.path.join(out, "client_raw.csv")),
        Stream(KUBECTL + ["exec", "deploy/attacker", "--", "sh", "-c",
                          "while :; do echo C $(cat /sys/class/net/eth0/statistics/tx_packets); sleep 1; done"],
               os.path.join(out, "ingress_raw.csv"), prefix="C "),
        Stream(KUBECTL + ["exec", vpod, "-c", "nginx", "--", "sh", "-c",
                          "while :; do echo C $(awk '/^Udp:/{x=$3} END{print x}' /proc/net/snmp); sleep 1; done"],
               os.path.join(out, "service_raw.csv"), prefix="C "),
    ]
    for s in streams:
        s.start()
    time.sleep(3)

    api("/api/controller/start")
    t0 = time.time()
    log(f"run start; profile={profile} params={cfg}")
    executed = []

    def run_attack(start, dur):
        time.sleep(max(0, t0 + start - time.time()))
        a = time.time()
        subprocess.run(KUBECTL + ["exec", "deploy/attacker", "--", "sh", "-c",
                                  f"timeout {dur} {HPING.format(ip=vip)} >/dev/null 2>&1; true"],
                       capture_output=True, timeout=dur + 60)
        executed.append({"kind": "attack", "start": a, "end": time.time(), "planned": [start, dur]})

    def run_flash(start, dur):
        time.sleep(max(0, t0 + start - time.time()))
        a = time.time()
        code = ("import socket,time\n"
                f"end=time.time()+{dur}\n"
                "while time.time()<end:\n"
                "  try:\n"
                "    s=socket.create_connection(('victim-svc',80),timeout=1)\n"
                "    s.sendall(b'GET / HTTP/1.1\\r\\nHost: v\\r\\nConnection: close\\r\\n\\r\\n'); s.recv(4096); s.close()\n"
                "  except Exception: pass\n")
        subprocess.run(KUBECTL + ["exec", client_pod, "--", "python", "-c", code], capture_output=True, timeout=dur + 60)
        executed.append({"kind": "flash_crowd", "start": a, "end": time.time(), "planned": [start, dur]})

    workers = [threading.Thread(target=run_flash, args=FLASH)] + \
              [threading.Thread(target=run_attack, args=a) for a in ATTACKS]
    for w in workers:
        w.start()
    while time.time() < t0 + DURATION:
        el = int(time.time() - t0)
        if el % 30 == 0:
            st = api("/api/controller/state")["state"]
            log(f"t={el}s action={st['action']} rev={st['rev']} meter_pps={st['meter_pps']}")
        time.sleep(1)
    for w in workers:
        w.join()
    t_end = time.time()
    api("/api/controller/stop")
    time.sleep(2)
    for s in streams:
        s.stop()
    off_after, rtt_after = clock_offset()
    log("run end; teardown")
    td = api("/api/controller/teardown")

    shutil.copy(os.path.join(DATA_DIR, run_id, "controller.jsonl"), os.path.join(out, "controller.jsonl"))
    # split client stream into requests and service windows
    with open(os.path.join(out, "client_raw.csv")) as f, \
         open(os.path.join(out, "client_requests.csv"), "w") as fr, \
         open(os.path.join(out, "client_windows.csv"), "w") as fw:
        fr.write("send_ts_builder,latency_ms,outcome\n")
        fw.write("window_end_builder,offered,ok,slo_viol_frac,p95_ms\n")
        for line in f:
            _, rest = line.rstrip("\n").split(",", 1)
            if rest.startswith("REQ,"):
                fr.write(rest[4:] + "\n")
            elif rest.startswith("WIN,"):
                w = json.loads(rest[4:])
                fw.write(f"{w['window_end']},{w['offered']},{w['ok']},{w['slo_viol_frac']},{w['p95_ms']}\n")
    with open(os.path.join(out, "counters.csv"), "w") as fc:
        fc.write("ts_local,series,value\n")
        for name, series in (("ingress_raw.csv", "attacker_tx_pkts"), ("service_raw.csv", "victim_udp_noports")):
            for line in open(os.path.join(out, name)):
                ts, rest = line.rstrip("\n").split(",", 1)
                fc.write(f"{ts},{series},{rest.split()[1]}\n")
    meta = {"run_id": run_id, "profile": profile, "run_index": run_idx, "t0_local": t0, "t_end_local": t_end,
            "duration_s": DURATION, "schedule_planned": {"flash_crowd": FLASH, "attacks": ATTACKS},
            "schedule_executed": sorted(executed, key=lambda e: e["start"]),
            "victim": {"pod": vpod, "ip": vip, "ifindex": vidx}, "link": {"rate": LINK[0], "tbf_latency": LINK[1]},
            "attack_cmd": HPING, "client": {"rps": 50, "workers": 10, "timeout_s": 2.0, "slo_latency_ms": 50},
            "builder_minus_local_s": {"before": off_before, "after": off_after, "rtt_before": rtt_before,
                                      "rtt_after": rtt_after},
            "controller_params": cfg, "warm_standby_setup": warm, "teardown": td}
    json.dump(meta, open(os.path.join(out, "meta.json"), "w"), indent=1)
    log(f"done -> {out}")


if __name__ == "__main__":
    main()
