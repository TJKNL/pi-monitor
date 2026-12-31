#!/usr/bin/env python3
"""Lightweight zero-dependency Raspberry Pi resource monitor & web server."""

from __future__ import annotations

import collections
import http.server
import json
import os
import pwd
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8099"))
SAMPLE_INTERVAL = max(2, int(os.environ.get("SAMPLE_INTERVAL", "5")))
PROC_HISTORY_INTERVAL = max(10, int(os.environ.get("PROC_HISTORY_INTERVAL", "30")))
FLUSH_INTERVAL = max(SAMPLE_INTERVAL, int(os.environ.get("FLUSH_INTERVAL", "60")))
CLIENT_ACTIVE_WINDOW = max(30, PROC_HISTORY_INTERVAL)
RAW_RETENTION_SEC = int(os.environ.get("RAW_RETENTION_SEC", str(24 * 3600)))
ROLLUP_RETENTION_SEC = int(os.environ.get("ROLLUP_RETENTION_SEC", str(14 * 24 * 3600)))
PROC_RETENTION_SEC = int(os.environ.get("PROC_RETENTION_SEC", str(24 * 3600)))

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
_DEFAULT_DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share")))
DB_PATH = Path(os.environ.get("DB_PATH", str(_DEFAULT_DATA_DIR / "pi-monitor" / "metrics.db")))

CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
NUM_CPUS = os.cpu_count() or 1
HOSTNAME = socket.gethostname()
STARTED_AT = time.time()

THROTTLE_BITS = {
    0x1: "Under-voltage now",
    0x2: "ARM freq capped now",
    0x4: "Throttled now",
    0x8: "Soft temp limit now",
    0x10000: "Under-voltage occurred",
    0x20000: "ARM freq cap occurred",
    0x40000: "Throttling occurred",
    0x80000: "Soft temp limit occurred",
}

SECRET_FLAG_RE = re.compile(
    r"(--?(?:token|api[-_]?key|access[-_]?token|refresh[-_]?token|secret|password|passwd|auth|bearer|credential|cookie|key))([=\s]+)(\S+)",
    re.IGNORECASE,
)
SECRET_ENV_RE = re.compile(
    r"\b([A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASS|AUTH|COOKIE|CREDENTIAL|DSN)[A-Z0-9_]*)=([^\s]+)",
    re.IGNORECASE,
)
LONG_OPAQUE_RE = re.compile(r"(?<![/\w.-])[A-Za-z0-9+/=_-]{36,}(?![/\w.-])")


def redact_cmdline(raw: str, max_len: int = 240) -> str:
    if not raw:
        return ""
    s = SECRET_FLAG_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", raw)
    s = SECRET_ENV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", s)
    s = LONG_OPAQUE_RE.sub("[REDACTED]", s)
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s


def read_text(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def get_device_model() -> str:
    raw = read_text("/sys/firmware/devicetree/base/model").strip("\x00\n ")
    if raw:
        return raw
    return f"Linux ({os.uname().machine})"


DEVICE_MODEL = get_device_model()


def detect_root_block_device() -> str:
    try:
        mounts = read_text("/proc/mounts").splitlines()
        src = ""
        for line in mounts:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "/":
                src = parts[0]
                break
        if src.startswith("/dev/"):
            dev = os.path.basename(os.path.realpath(src))
            m = re.match(r"^(mmcblk\d+|nvme\d+n\d+)p\d+$", dev)
            if m:
                return m.group(1)
            m = re.match(r"^([a-z]+)\d+$", dev)
            if m:
                return m.group(1)
            return dev
    except Exception:
        pass
    return "mmcblk0"


ROOT_DISK_DEV = detect_root_block_device()
_UID_CACHE: dict[int, str] = {}


def uid_to_name(uid: int) -> str:
    if uid in _UID_CACHE:
        return _UID_CACHE[uid]
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = str(uid)
    if len(_UID_CACHE) < 512:
        _UID_CACHE[uid] = name
    return name


def decode_throttle(mask: int | None) -> dict:
    if mask is None:
        return {"raw": None, "active": [], "past": [], "ok": True}
    active = [label for bit, label in THROTTLE_BITS.items() if bit < 0x10000 and (mask & bit)]
    past = [label for bit, label in THROTTLE_BITS.items() if bit >= 0x10000 and (mask & bit)]
    return {"raw": hex(mask), "mask": mask, "active": active, "past": past, "ok": mask == 0}


GENERIC_SCRIPT_NAMES = frozenset(
    {
        "index.js",
        "index.mjs",
        "index.cjs",
        "index.ts",
        "server.js",
        "server.mjs",
        "server.cjs",
        "app.js",
        "app.py",
        "main.js",
        "main.py",
        "cli.js",
        "cli.py",
        "run.py",
        "__main__.py",
        "wsgi.py",
        "asgi.py",
    }
)
_SKIP_PARENT_DIRS = frozenset(
    {
        "dist",
        "build",
        "src",
        "lib",
        "bin",
        "out",
        "app",
        "pkg",
        "cmd",
        "scripts",
        "home",
        "opt",
        "srv",
        "usr",
        "var",
        "root",
        "etc",
        "tmp",
        "[REDACTED]",
    }
)


def _script_label(path: str) -> str:
    base = os.path.basename(path)
    if not base or base not in GENERIC_SCRIPT_NAMES:
        return base
    dirs = [d for d in os.path.dirname(path).split("/") if d and d not in (".", "..")]
    for parent in reversed(dirs):
        if parent not in _SKIP_PARENT_DIRS:
            return f"{parent}/{base}"
    return base


def friendly_proc_name(comm: str, cmdline: str) -> str:
    if not cmdline:
        return comm
    parts = cmdline.split()

    if comm in ("python", "python3") or comm.startswith("python3."):
        if "-m" in parts:
            idx = parts.index("-m")
            if idx + 1 < len(parts):
                return f"{parts[idx + 1]} (py)"
        for p in parts[1:]:
            if not p.startswith("-") and p != "[REDACTED]":
                label = _script_label(p)
                if label and label != "-c":
                    return f"{label} (py)"
                break
    if comm == "MainThread" and parts:
        exe_base = os.path.basename(parts[0])
        if (
            exe_base
            and exe_base not in ("node", "python", "python3", "MainThread", "[REDACTED]")
            and not exe_base.startswith("python3.")
        ):
            return exe_base
    if comm in ("node", "MainThread") and len(parts) > 1:
        for p in parts[1:]:
            if not p.startswith("-") and p != "[REDACTED]":
                label = _script_label(p)
                if label:
                    return f"{label} ({'node' if comm == 'node' else 'mt'})"
                break
    return comm


def init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS samples (
            ts INTEGER PRIMARY KEY,
            cpu REAL,
            cpu_user REAL,
            cpu_sys REAL,
            cpu_iowait REAL,
            mem_used INTEGER,
            mem_avail INTEGER,
            mem_cached INTEGER,
            mem_total INTEGER,
            swap_used INTEGER,
            swap_total INTEGER,
            load1 REAL,
            load5 REAL,
            load15 REAL,
            temp REAL,
            disk_used INTEGER,
            disk_total INTEGER,
            disk_r_bps REAL,
            disk_w_bps REAL,
            net_rx_bps REAL,
            net_tx_bps REAL,
            throttled INTEGER,
            procs_total INTEGER,
            procs_running INTEGER
        );

        CREATE TABLE IF NOT EXISTS samples_1m (
            ts INTEGER PRIMARY KEY,
            cpu REAL,
            cpu_max REAL,
            cpu_user REAL,
            cpu_sys REAL,
            cpu_iowait REAL,
            mem_used INTEGER,
            mem_used_max INTEGER,
            mem_avail INTEGER,
            mem_cached INTEGER,
            mem_total INTEGER,
            swap_used INTEGER,
            swap_total INTEGER,
            load1 REAL,
            load5 REAL,
            load15 REAL,
            temp REAL,
            temp_max REAL,
            disk_used INTEGER,
            disk_total INTEGER,
            disk_r_bps REAL,
            disk_w_bps REAL,
            net_rx_bps REAL,
            net_tx_bps REAL,
            throttled INTEGER,
            procs_total INTEGER,
            procs_running INTEGER,
            n INTEGER
        );

        CREATE TABLE IF NOT EXISTS proc_samples (
            ts INTEGER NOT NULL,
            pid INTEGER NOT NULL,
            name TEXT NOT NULL,
            comm TEXT NOT NULL,
            user TEXT NOT NULL,
            cmdline TEXT NOT NULL,
            cpu REAL NOT NULL,
            cpu_core REAL NOT NULL,
            mem_bytes INTEGER NOT NULL,
            mem_pct REAL NOT NULL,
            state TEXT NOT NULL,
            threads INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_proc_ts ON proc_samples(ts);
        DROP INDEX IF EXISTS idx_proc_name_ts;
        """
    )
    conn.commit()
    return conn


class Collector:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_lock = threading.Lock()
        self.conn = init_db(db_path)

        self.state_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.latest_snapshot: dict | None = None
        self.latest_procs: list[dict] = []
        self.recent_samples: collections.deque = collections.deque(maxlen=360)

        self._prev_cpu: dict[str, list[int]] | None = None
        self._prev_procs: dict[int, tuple[int, int]] = {}
        self._prev_proc_time: float | None = None
        self._proc_meta_cache: dict[tuple[int, int, str], tuple[str, str, str]] = {}
        self._prev_proc_total_cpu: int | None = None
        self._last_proc_scan: float = 0.0
        self._last_client_activity: float = 0.0
        self._last_top_procs: list[dict] = []
        self._last_self_rss: int = 0
        self._last_sampled_procs: int = 0
        self._prev_net: dict[str, tuple[int, int]] | None = None
        self._prev_net_time: float | None = None
        self._prev_disk: tuple[int, int] | None = None
        self._prev_disk_time: float | None = None

        self._throttle_mask: int | None = None
        self._vcgencmd_available: bool = True
        self._last_throttle_poll: float = 0.0

        self._pending_samples: list[dict] = []
        self._pending_rollups: list[dict] = []
        self._pending_procs: list[tuple] = []
        self._rollup_bucket: int | None = None
        self._rollup_acc: list[dict] = []
        self._last_flush: float = time.time()
        self._last_proc_persist: float = 0.0
        self._last_prune: float = 0.0

    def note_client_activity(self) -> None:
        self._last_client_activity = time.time()

    def _read_cpu_stat(self) -> dict[str, list[int]]:
        out: dict[str, list[int]] = {}
        for line in read_text("/proc/stat").splitlines():
            if line.startswith("cpu"):
                parts = line.split()
                key = parts[0]
                if key == "cpu" or key[3:].isdigit():
                    nums = [int(x) for x in parts[1:9]]
                    while len(nums) < 8:
                        nums.append(0)
                    out[key] = nums
        return out

    def _read_meminfo(self) -> dict[str, int]:
        info: dict[str, int] = {}
        for line in read_text("/proc/meminfo").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                tok = v.strip().split()
                if tok and tok[0].isdigit():
                    info[k] = int(tok[0]) * 1024
        mem_total = info.get("MemTotal", 0)
        mem_avail = info.get("MemAvailable", info.get("MemFree", 0))
        mem_buffers = info.get("Buffers", 0)
        mem_cached = info.get("Cached", 0) + info.get("SReclaimable", 0) - info.get("Shmem", 0)
        if mem_cached < 0:
            mem_cached = info.get("Cached", 0)
        mem_used = max(0, mem_total - mem_avail)
        swap_total = info.get("SwapTotal", 0)
        swap_free = info.get("SwapFree", 0)
        swap_used = max(0, swap_total - swap_free)
        return {
            "total": mem_total,
            "used": mem_used,
            "available": mem_avail,
            "buffers": mem_buffers,
            "cached": mem_cached + mem_buffers,
            "swap_total": swap_total,
            "swap_used": swap_used,
        }

    def _read_temp(self) -> float | None:
        raw = read_text("/sys/class/thermal/thermal_zone0/temp").strip()
        if raw.isdigit() or (raw.startswith("-") and raw[1:].isdigit()):
            return round(int(raw) / 1000.0, 1)
        return None

    def _poll_throttle(self, now: float) -> int | None:
        if not self._vcgencmd_available:
            return None
        if now - self._last_throttle_poll < 30 and self._last_throttle_poll > 0:
            return self._throttle_mask
        self._last_throttle_poll = now
        try:
            proc = subprocess.run(
                ["vcgencmd", "get_throttled"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0 and "=" in proc.stdout:
                val = proc.stdout.strip().split("=", 1)[1]
                self._throttle_mask = int(val, 16)
        except FileNotFoundError:
            self._vcgencmd_available = False
            self._throttle_mask = None
        except Exception:
            pass
        return self._throttle_mask

    def _read_load_uptime(self) -> tuple[float, float, float, int, int, float]:
        load_txt = read_text("/proc/loadavg").split()
        load1 = float(load_txt[0]) if len(load_txt) > 0 else 0.0
        load5 = float(load_txt[1]) if len(load_txt) > 1 else 0.0
        load15 = float(load_txt[2]) if len(load_txt) > 2 else 0.0
        running, total = 0, 0
        if len(load_txt) > 3 and "/" in load_txt[3]:
            r_s, t_s = load_txt[3].split("/", 1)
            running, total = int(r_s), int(t_s)
        up_txt = read_text("/proc/uptime").split()
        uptime = float(up_txt[0]) if up_txt else 0.0
        return load1, load5, load15, running, total, uptime

    def _read_disk(self, now: float) -> dict:
        st = os.statvfs("/")
        disk_total = st.f_blocks * st.f_frsize
        disk_avail = st.f_bavail * st.f_frsize
        disk_used = max(0, (st.f_blocks - st.f_bfree) * st.f_frsize)
        disk_pct = (disk_used / (disk_used + disk_avail) * 100.0) if (disk_used + disk_avail) else 0.0

        r_bps, w_bps = 0.0, 0.0
        read_sec, write_sec = None, None
        for line in read_text("/proc/diskstats").splitlines():
            parts = line.split()
            if len(parts) >= 10 and parts[2] == ROOT_DISK_DEV:
                read_sec = int(parts[5])
                write_sec = int(parts[9])
                break
        if read_sec is not None and write_sec is not None:
            if self._prev_disk is not None and self._prev_disk_time is not None:
                dt = now - self._prev_disk_time
                if dt > 0:
                    dr = max(0, read_sec - self._prev_disk[0])
                    dw = max(0, write_sec - self._prev_disk[1])
                    r_bps = (dr * 512.0) / dt
                    w_bps = (dw * 512.0) / dt
            self._prev_disk = (read_sec, write_sec)
            self._prev_disk_time = now

        return {
            "device": ROOT_DISK_DEV,
            "total": disk_total,
            "used": disk_used,
            "available": disk_avail,
            "pct": round(disk_pct, 1),
            "read_bps": round(r_bps, 1),
            "write_bps": round(w_bps, 1),
        }

    def _read_net(self, now: float) -> tuple[float, float, list[dict]]:
        cur: dict[str, tuple[int, int]] = {}
        for line in read_text("/proc/net/dev").splitlines()[2:]:
            if ":" not in line:
                continue
            iface, data = line.split(":", 1)
            iface = iface.strip()
            if iface == "lo" or iface.startswith("veth"):
                continue
            fields = data.split()
            if len(fields) >= 9:
                cur[iface] = (int(fields[0]), int(fields[8]))

        ifaces = []
        tot_rx, tot_tx = 0.0, 0.0
        dt = (now - self._prev_net_time) if self._prev_net_time is not None else 0.0
        for iface, (rx, tx) in sorted(cur.items()):
            rx_bps, tx_bps = 0.0, 0.0
            if self._prev_net and iface in self._prev_net and dt > 0:
                prx, ptx = self._prev_net[iface]
                rx_bps = max(0, rx - prx) / dt
                tx_bps = max(0, tx - ptx) / dt
            if not iface.startswith(("docker", "br-")):
                tot_rx += rx_bps
                tot_tx += tx_bps
            if rx > 0 or tx > 0 or iface.startswith(("eth", "en", "wl")):
                ifaces.append(
                    {
                        "name": iface,
                        "rx_bps": round(rx_bps, 1),
                        "tx_bps": round(tx_bps, 1),
                        "rx_total": rx,
                        "tx_total": tx,
                    }
                )
        self._prev_net = cur
        self._prev_net_time = now
        return round(tot_rx, 1), round(tot_tx, 1), ifaces

    def _read_procs(self, now: float, mem_total: int, total_cpu_delta: int | None) -> list[dict]:
        new_prev: dict[int, tuple[int, int]] = {}
        new_meta: dict[tuple[int, int, str], tuple[str, str, str]] = {}
        procs: list[dict] = []
        dt = (now - self._prev_proc_time) if self._prev_proc_time is not None else 0.0

        try:
            entries = os.listdir("/proc")
        except OSError:
            return []

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            base = f"/proc/{pid}"
            try:
                with open(f"{base}/stat", encoding="utf-8", errors="replace") as f:
                    stat_txt = f.read()
            except OSError:
                continue
            rparen = stat_txt.rfind(")")
            lparen = stat_txt.find("(")
            if rparen == -1 or lparen == -1:
                continue
            comm = stat_txt[lparen + 1 : rparen]
            rest = stat_txt[rparen + 2 :].split()
            if len(rest) < 22:
                continue

            state = rest[0]
            utime = int(rest[11])
            stime = int(rest[12])
            threads = int(rest[17])
            starttime = int(rest[19])
            rss_pages = int(rest[21])
            ticks = utime + stime
            new_prev[pid] = (ticks, starttime)

            cpu_pct = 0.0
            cpu_core_pct = 0.0
            prev = self._prev_procs.get(pid)
            if prev is not None and prev[1] == starttime and dt > 0:
                dticks = max(0, ticks - prev[0])
                cpu_core_pct = (dticks / (CLK_TCK * dt)) * 100.0
                if total_cpu_delta and total_cpu_delta > 0:
                    cpu_pct = (dticks / total_cpu_delta) * 100.0
                else:
                    cpu_pct = cpu_core_pct / NUM_CPUS

            rss_bytes = rss_pages * PAGE_SIZE
            mem_pct = (rss_bytes / mem_total * 100.0) if mem_total else 0.0

            meta_key = (pid, starttime, comm)
            cached = self._proc_meta_cache.get(meta_key)
            if cached is not None:
                user, display_cmd, name = cached
            else:
                uid = -1
                try:
                    uid = os.stat(base).st_uid
                except OSError:
                    pass
                user = uid_to_name(uid) if uid >= 0 else "?"

                cmdline = ""
                try:
                    with open(f"{base}/cmdline", "rb") as f:
                        raw_cmd = f.read()
                    if raw_cmd:
                        cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                except OSError:
                    pass
                safe_cmd = redact_cmdline(cmdline)
                name = friendly_proc_name(comm, safe_cmd)
                display_cmd = safe_cmd or comm
            new_meta[meta_key] = (user, display_cmd, name)

            procs.append(
                {
                    "pid": pid,
                    "name": name,
                    "comm": comm,
                    "user": user,
                    "cmdline": display_cmd,
                    "cpu": round(min(100.0, cpu_pct), 2),
                    "cpu_core": round(min(NUM_CPUS * 100.0, cpu_core_pct), 1),
                    "mem_bytes": rss_bytes,
                    "mem_pct": round(mem_pct, 2),
                    "state": state,
                    "threads": threads,
                }
            )

        self._prev_procs = new_prev
        self._proc_meta_cache = new_meta
        self._prev_proc_time = now
        return procs

    def collect_once(self) -> dict:
        now = time.time()
        ts = int(now)

        cur_cpu = self._read_cpu_stat()
        cpu_pct = cpu_user = cpu_sys = cpu_iowait = 0.0
        total_cpu_delta = None
        cores: list[float] = [0.0] * NUM_CPUS

        if self._prev_cpu is not None and "cpu" in cur_cpu and "cpu" in self._prev_cpu:
            cur_t = cur_cpu["cpu"]
            prv_t = self._prev_cpu["cpu"]
            deltas = [max(0, c - p) for c, p in zip(cur_t, prv_t, strict=False)]
            tot = sum(deltas)
            total_cpu_delta = tot
            if tot > 0:
                idle_all = deltas[3] + deltas[4]
                cpu_pct = ((tot - idle_all) / tot) * 100.0
                cpu_user = ((deltas[0] + deltas[1]) / tot) * 100.0
                cpu_sys = ((deltas[2] + deltas[5] + deltas[6] + deltas[7]) / tot) * 100.0
                cpu_iowait = (deltas[4] / tot) * 100.0

            core_vals = []
            for idx in range(NUM_CPUS):
                k = f"cpu{idx}"
                if k in cur_cpu and k in self._prev_cpu:
                    cd = [max(0, c - p) for c, p in zip(cur_cpu[k], self._prev_cpu[k], strict=False)]
                    ct = sum(cd)
                    if ct > 0:
                        core_vals.append(round(((ct - cd[3] - cd[4]) / ct) * 100.0, 1))
                    else:
                        core_vals.append(0.0)
                else:
                    core_vals.append(0.0)
            cores = core_vals

        self._prev_cpu = cur_cpu

        cur_total_cpu_sum = sum(cur_cpu["cpu"]) if "cpu" in cur_cpu else None
        mem = self._read_meminfo()
        temp = self._read_temp()
        throttle_mask = self._poll_throttle(now)
        load1, load5, load15, procs_running, procs_total, uptime = self._read_load_uptime()
        disk = self._read_disk(now)
        net_rx_bps, net_tx_bps, ifaces = self._read_net(now)

        need_proc_persist = (
            total_cpu_delta is not None
            and (now - self._last_proc_persist >= PROC_HISTORY_INTERVAL)
        )
        client_active = (now - self._last_client_activity) <= CLIENT_ACTIVE_WINDOW
        should_scan_procs = (
            self._prev_proc_time is None
            or total_cpu_delta is None
            or need_proc_persist
            or client_active
            or (now - self._last_proc_scan >= PROC_HISTORY_INTERVAL)
        )

        procs: list[dict] | None = None
        hist_procs: list[dict] = []
        my_pid = os.getpid()
        if should_scan_procs:
            proc_total_cpu_delta = None
            if cur_total_cpu_sum is not None and self._prev_proc_total_cpu is not None:
                delta = cur_total_cpu_sum - self._prev_proc_total_cpu
                if delta > 0:
                    proc_total_cpu_delta = delta
            procs = self._read_procs(now, mem["total"], proc_total_cpu_delta)
            self._prev_proc_total_cpu = cur_total_cpu_sum
            self._last_proc_scan = now

            by_cpu = sorted(procs, key=lambda p: (p["cpu"], p["mem_bytes"]), reverse=True)
            by_mem = sorted(procs, key=lambda p: (p["mem_bytes"], p["cpu"]), reverse=True)
            hist_pids = set()
            for p in by_cpu[:12] + by_mem[:12]:
                if p["pid"] not in hist_pids:
                    hist_pids.add(p["pid"])
                    hist_procs.append(p)

            self_rss = 0
            for p in procs:
                if p["pid"] == my_pid:
                    self_rss = p["mem_bytes"]
                    break
            self._last_top_procs = hist_procs[:20]
            self._last_self_rss = self_rss
            self._last_sampled_procs = len(procs)
        else:
            self_rss = self._last_self_rss

        sample = {
            "ts": ts,
            "cpu": round(cpu_pct, 1),
            "cpu_user": round(cpu_user, 1),
            "cpu_sys": round(cpu_sys, 1),
            "cpu_iowait": round(cpu_iowait, 1),
            "mem_used": mem["used"],
            "mem_avail": mem["available"],
            "mem_cached": mem["cached"],
            "mem_total": mem["total"],
            "swap_used": mem["swap_used"],
            "swap_total": mem["swap_total"],
            "load1": round(load1, 2),
            "load5": round(load5, 2),
            "load15": round(load15, 2),
            "temp": temp,
            "disk_used": disk["used"],
            "disk_total": disk["total"],
            "disk_r_bps": disk["read_bps"],
            "disk_w_bps": disk["write_bps"],
            "net_rx_bps": net_rx_bps,
            "net_tx_bps": net_tx_bps,
            "throttled": throttle_mask if throttle_mask is not None else 0,
            "procs_total": procs_total,
            "procs_running": procs_running,
        }

        snapshot = {
            "ts": ts,
            "host": HOSTNAME,
            "model": DEVICE_MODEL,
            "cores_count": NUM_CPUS,
            "uptime": round(uptime, 1),
            "sample_interval": SAMPLE_INTERVAL,
            "proc_history_interval": PROC_HISTORY_INTERVAL,
            "cpu": {
                "total": sample["cpu"],
                "user": sample["cpu_user"],
                "sys": sample["cpu_sys"],
                "iowait": sample["cpu_iowait"],
                "cores": cores,
            },
            "mem": {
                **mem,
                "pct": round((mem["used"] / mem["total"] * 100.0) if mem["total"] else 0.0, 1),
                "swap_pct": round(
                    (mem["swap_used"] / mem["swap_total"] * 100.0) if mem["swap_total"] else 0.0,
                    1,
                ),
            },
            "load": {"1m": sample["load1"], "5m": sample["load5"], "15m": sample["load15"]},
            "temp": temp,
            "throttle": decode_throttle(throttle_mask),
            "disk": disk,
            "net": {"rx_bps": net_rx_bps, "tx_bps": net_tx_bps, "interfaces": ifaces},
            "procs_summary": {
                "total": procs_total,
                "running": procs_running,
                "sampled": self._last_sampled_procs,
            },
            "top_procs": self._last_top_procs,
            "daemon": {
                "pid": my_pid,
                "rss_bytes": self_rss,
                "uptime_sec": round(now - STARTED_AT, 1),
                "db_bytes": self._db_size_bytes(),
            },
        }

        if total_cpu_delta is not None:
            with self.state_lock:
                self.latest_snapshot = snapshot
                if procs is not None:
                    self.latest_procs = procs
                self.recent_samples.append(sample)
                self._pending_samples.append(sample)
                self._accumulate_rollup(sample)
                if need_proc_persist:
                    self._last_proc_persist = now
                    for p in hist_procs[:24]:
                        self._pending_procs.append(
                            (
                                ts,
                                p["pid"],
                                p["name"],
                                p["comm"],
                                p["user"],
                                p["cmdline"],
                                p["cpu"],
                                p["cpu_core"],
                                p["mem_bytes"],
                                p["mem_pct"],
                                p["state"],
                                p["threads"],
                            )
                        )
            if now - self._last_flush >= FLUSH_INTERVAL:
                self.flush()
            if now - self._last_prune >= 3600:
                self._last_prune = now
                self.prune()
        else:
            with self.state_lock:
                self.latest_snapshot = snapshot
                if procs is not None:
                    self.latest_procs = procs

        return snapshot

    def _accumulate_rollup(self, sample: dict) -> None:
        bucket = (sample["ts"] // 60) * 60
        if self._rollup_bucket is None:
            self._rollup_bucket = bucket
        if bucket != self._rollup_bucket:
            self._finalize_rollup_bucket()
            self._rollup_bucket = bucket
        self._rollup_acc.append(sample)

    def _finalize_rollup_bucket(self) -> None:
        if not self._rollup_acc or self._rollup_bucket is None:
            return
        rows = self._rollup_acc
        n = len(rows)
        temps = [r["temp"] for r in rows if r["temp"] is not None]
        rollup = {
            "ts": self._rollup_bucket,
            "cpu": round(sum(r["cpu"] for r in rows) / n, 1),
            "cpu_max": round(max(r["cpu"] for r in rows), 1),
            "cpu_user": round(sum(r["cpu_user"] for r in rows) / n, 1),
            "cpu_sys": round(sum(r["cpu_sys"] for r in rows) / n, 1),
            "cpu_iowait": round(sum(r["cpu_iowait"] for r in rows) / n, 1),
            "mem_used": int(sum(r["mem_used"] for r in rows) / n),
            "mem_used_max": int(max(r["mem_used"] for r in rows)),
            "mem_avail": int(sum(r["mem_avail"] for r in rows) / n),
            "mem_cached": int(sum(r["mem_cached"] for r in rows) / n),
            "mem_total": rows[-1]["mem_total"],
            "swap_used": int(sum(r["swap_used"] for r in rows) / n),
            "swap_total": rows[-1]["swap_total"],
            "load1": round(sum(r["load1"] for r in rows) / n, 2),
            "load5": round(sum(r["load5"] for r in rows) / n, 2),
            "load15": round(sum(r["load15"] for r in rows) / n, 2),
            "temp": round(sum(temps) / len(temps), 1) if temps else None,
            "temp_max": round(max(temps), 1) if temps else None,
            "disk_used": rows[-1]["disk_used"],
            "disk_total": rows[-1]["disk_total"],
            "disk_r_bps": round(sum(r["disk_r_bps"] for r in rows) / n, 1),
            "disk_w_bps": round(sum(r["disk_w_bps"] for r in rows) / n, 1),
            "net_rx_bps": round(sum(r["net_rx_bps"] for r in rows) / n, 1),
            "net_tx_bps": round(sum(r["net_tx_bps"] for r in rows) / n, 1),
            "throttled": max(r["throttled"] for r in rows),
            "procs_total": int(sum(r["procs_total"] for r in rows) / n),
            "procs_running": int(sum(r["procs_running"] for r in rows) / n),
            "n": n,
        }
        self._rollup_acc = []
        self._pending_rollups.append(rollup)

    def flush(self) -> None:
        with self.state_lock:
            samples = self._pending_samples
            self._pending_samples = []
            procs = self._pending_procs
            self._pending_procs = []
            rollups = self._pending_rollups
            self._pending_rollups = []
            self._last_flush = time.time()

        if not samples and not procs and not rollups:
            return

        with self.db_lock:
            try:
                cur = self.conn.cursor()
                if samples:
                    cur.executemany(
                        """
                        INSERT OR REPLACE INTO samples (
                            ts, cpu, cpu_user, cpu_sys, cpu_iowait,
                            mem_used, mem_avail, mem_cached, mem_total,
                            swap_used, swap_total, load1, load5, load15,
                            temp, disk_used, disk_total, disk_r_bps, disk_w_bps,
                            net_rx_bps, net_tx_bps, throttled, procs_total, procs_running
                        ) VALUES (
                            :ts, :cpu, :cpu_user, :cpu_sys, :cpu_iowait,
                            :mem_used, :mem_avail, :mem_cached, :mem_total,
                            :swap_used, :swap_total, :load1, :load5, :load15,
                            :temp, :disk_used, :disk_total, :disk_r_bps, :disk_w_bps,
                            :net_rx_bps, :net_tx_bps, :throttled, :procs_total, :procs_running
                        )
                        """,
                        samples,
                    )
                if rollups:
                    cur.executemany(
                        """
                        INSERT OR REPLACE INTO samples_1m (
                            ts, cpu, cpu_max, cpu_user, cpu_sys, cpu_iowait,
                            mem_used, mem_used_max, mem_avail, mem_cached, mem_total,
                            swap_used, swap_total, load1, load5, load15,
                            temp, temp_max, disk_used, disk_total, disk_r_bps, disk_w_bps,
                            net_rx_bps, net_tx_bps, throttled, procs_total, procs_running, n
                        ) VALUES (
                            :ts, :cpu, :cpu_max, :cpu_user, :cpu_sys, :cpu_iowait,
                            :mem_used, :mem_used_max, :mem_avail, :mem_cached, :mem_total,
                            :swap_used, :swap_total, :load1, :load5, :load15,
                            :temp, :temp_max, :disk_used, :disk_total, :disk_r_bps, :disk_w_bps,
                            :net_rx_bps, :net_tx_bps, :throttled, :procs_total, :procs_running, :n
                        )
                        """,
                        rollups,
                    )
                if procs:
                    cur.executemany(
                        """
                        INSERT INTO proc_samples (
                            ts, pid, name, comm, user, cmdline,
                            cpu, cpu_core, mem_bytes, mem_pct, state, threads
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        procs,
                    )
                self.conn.commit()
            except Exception as exc:
                print(f"[pi-monitor] flush error: {exc}", file=sys.stderr, flush=True)

    def prune(self) -> None:
        now = int(time.time())
        with self.db_lock:
            try:
                cur = self.conn.cursor()
                cur.execute("DELETE FROM samples WHERE ts < ?", (now - RAW_RETENTION_SEC,))
                cur.execute("DELETE FROM samples_1m WHERE ts < ?", (now - ROLLUP_RETENTION_SEC,))
                cur.execute("DELETE FROM proc_samples WHERE ts < ?", (now - PROC_RETENTION_SEC,))
                self.conn.commit()
            except Exception as exc:
                print(f"[pi-monitor] prune error: {exc}", file=sys.stderr, flush=True)

    def _db_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            try:
                total += p.stat().st_size
            except OSError:
                pass
        return total

    def get_history(self, range_key: str) -> dict:
        range_map = {
            "15m": (15 * 60, "raw"),
            "1h": (3600, "raw"),
            "6h": (6 * 3600, "raw"),
            "24h": (24 * 3600, "1m"),
            "7d": (7 * 24 * 3600, "1m"),
            "14d": (14 * 24 * 3600, "1m"),
        }
        span, source = range_map.get(range_key, (3600, "raw"))
        since = int(time.time()) - span

        rows = []
        with self.db_lock:
            if source == "raw":
                cur = self.conn.execute(
                    "SELECT * FROM samples WHERE ts >= ? ORDER BY ts ASC",
                    (since,),
                )
                rows = [dict(r) for r in cur.fetchall()]
            else:
                cur = self.conn.execute(
                    "SELECT * FROM samples_1m WHERE ts >= ? ORDER BY ts ASC",
                    (since,),
                )
                rows = [dict(r) for r in cur.fetchall()]
                if len(rows) < 5:
                    cur = self.conn.execute(
                        "SELECT * FROM samples WHERE ts >= ? ORDER BY ts ASC",
                        (since,),
                    )
                    rows = [dict(r) for r in cur.fetchall()]
                    source = "raw"

        if source == "raw":
            last_db_ts = rows[-1]["ts"] if rows else 0
            with self.state_lock:
                for s in self.recent_samples:
                    if s["ts"] >= since and s["ts"] > last_db_ts:
                        rows.append(s)

        max_pts = 360
        if len(rows) > max_pts:
            bucket_size = len(rows) / max_pts
            sampled = []
            i = 0.0
            while int(i) < len(rows):
                start = int(i)
                end = min(len(rows), max(start + 1, int(i + bucket_size)))
                chunk = rows[start:end]
                temps = [c["temp"] for c in chunk if c.get("temp") is not None]
                def avg(k: str, _chunk: list[dict] = chunk) -> float:
                    return sum(c[k] for c in _chunk) / len(_chunk)
                sampled.append(
                    {
                        "ts": chunk[-1]["ts"],
                        "cpu": round(avg("cpu"), 1),
                        "cpu_max": round(max(c.get("cpu_max", c["cpu"]) for c in chunk), 1),
                        "cpu_user": round(avg("cpu_user"), 1),
                        "cpu_sys": round(avg("cpu_sys"), 1),
                        "cpu_iowait": round(avg("cpu_iowait"), 1),
                        "mem_used": int(avg("mem_used")),
                        "mem_used_max": int(max(c.get("mem_used_max", c["mem_used"]) for c in chunk)),
                        "mem_avail": int(avg("mem_avail")),
                        "mem_cached": int(avg("mem_cached")),
                        "mem_total": chunk[-1]["mem_total"],
                        "swap_used": int(avg("swap_used")),
                        "swap_total": chunk[-1]["swap_total"],
                        "load1": round(avg("load1"), 2),
                        "load5": round(avg("load5"), 2),
                        "load15": round(avg("load15"), 2),
                        "temp": round(sum(temps) / len(temps), 1) if temps else None,
                        "temp_max": (
                            round(max(c.get("temp_max") or c.get("temp") or 0 for c in chunk), 1)
                            if temps
                            else None
                        ),
                        "disk_used": chunk[-1]["disk_used"],
                        "disk_total": chunk[-1]["disk_total"],
                        "disk_r_bps": round(avg("disk_r_bps"), 1),
                        "disk_w_bps": round(avg("disk_w_bps"), 1),
                        "net_rx_bps": round(avg("net_rx_bps"), 1),
                        "net_tx_bps": round(avg("net_tx_bps"), 1),
                        "throttled": max(c["throttled"] for c in chunk),
                    }
                )
                i += bucket_size
            rows = sampled

        return {
            "range": range_key,
            "source": source,
            "count": len(rows),
            "points": rows,
        }

    def get_processes(self, mode: str, sort_by: str, limit: int, query: str = "") -> dict:
        q = query.strip().lower()
        if mode == "now":
            with self.state_lock:
                items = list(self.latest_procs)
                ts = self.latest_snapshot["ts"] if self.latest_snapshot else int(time.time())
            if q:
                items = [
                    p
                    for p in items
                    if q in p["name"].lower()
                    or q in p["comm"].lower()
                    or q in p["cmdline"].lower()
                    or q in p["user"].lower()
                    or q == str(p["pid"])
                ]
            if sort_by == "mem":
                items.sort(key=lambda p: (p["mem_bytes"], p["cpu"]), reverse=True)
            elif sort_by == "name":
                items.sort(key=lambda p: p["name"].lower())
            else:
                items.sort(key=lambda p: (p["cpu"], p["mem_bytes"]), reverse=True)
            return {"mode": "now", "ts": ts, "total": len(items), "items": items[:limit]}

        span_map = {
            "15m": 15 * 60,
            "1h": 3600,
            "6h": 6 * 3600,
            "24h": 24 * 3600,
            "7d": 24 * 3600,
        }
        span = span_map.get(mode, 3600)
        since = int(time.time()) - span
        with self.db_lock:
            cur = self.conn.execute(
                """
                SELECT
                    name,
                    MAX(comm) AS comm,
                    MAX(user) AS user,
                    MAX(cmdline) AS cmdline,
                    AVG(cpu) AS avg_cpu,
                    MAX(cpu) AS max_cpu,
                    MAX(cpu_core) AS max_cpu_core,
                    AVG(mem_bytes) AS avg_mem_bytes,
                    MAX(mem_bytes) AS max_mem_bytes,
                    MAX(mem_pct) AS max_mem_pct,
                    COUNT(*) AS samples,
                    MAX(ts) AS last_ts
                FROM proc_samples
                WHERE ts >= ?
                GROUP BY name
                """,
                (since,),
            )
            items = [dict(r) for r in cur.fetchall()]
        if q:
            items = [
                p
                for p in items
                if q in p["name"].lower()
                or q in p["comm"].lower()
                or q in p["cmdline"].lower()
                or q in p["user"].lower()
            ]
        if sort_by == "mem":
            items.sort(key=lambda p: (p["max_mem_bytes"], p["max_cpu"]), reverse=True)
        elif sort_by == "name":
            items.sort(key=lambda p: p["name"].lower())
        else:
            items.sort(key=lambda p: (p["avg_cpu"], p["max_cpu"]), reverse=True)
        return {"mode": mode, "since": since, "total": len(items), "items": items[:limit]}

    def get_snapshot_at(self, target_ts: int) -> dict:
        with self.db_lock:
            before = self.conn.execute(
                "SELECT ts FROM proc_samples WHERE ts <= ? ORDER BY ts DESC LIMIT 1",
                (target_ts,),
            ).fetchone()
            after = self.conn.execute(
                "SELECT ts FROM proc_samples WHERE ts >= ? ORDER BY ts ASC LIMIT 1",
                (target_ts,),
            ).fetchone()
            candidates = [r["ts"] for r in (before, after) if r is not None]
            if not candidates:
                return {"requested_ts": target_ts, "matched_ts": None, "items": []}
            matched_ts = min(candidates, key=lambda t: abs(t - target_ts))
            diff = abs(matched_ts - target_ts)
            cur = self.conn.execute(
                """
                SELECT pid, name, comm, user, cmdline, cpu, cpu_core, mem_bytes, mem_pct, state, threads
                FROM proc_samples
                WHERE ts = ?
                ORDER BY cpu DESC, mem_bytes DESC
                """,
                (matched_ts,),
            )
            items = [dict(r) for r in cur.fetchall()]
            return {
                "requested_ts": target_ts,
                "matched_ts": matched_ts,
                "diff_sec": diff,
                "items": items,
            }

    def run_loop(self) -> None:
        self.collect_once()
        if not self.stop_event.wait(0.8):
            self.collect_once()
            self.flush()

        while not self.stop_event.wait(SAMPLE_INTERVAL):
            try:
                self.collect_once()
            except Exception as exc:
                print(f"[pi-monitor] collect error: {exc}", file=sys.stderr, flush=True)

        self._finalize_rollup_bucket()
        self.flush()


class Handler(http.server.BaseHTTPRequestHandler):
    collector: Collector = None  # type: ignore

    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, obj: dict, status: int = 200) -> None:
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _send_asset(
        self,
        path: Path,
        content_type: str,
        cache_control: str = "no-cache",
    ) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self._send_json({"error": "dashboard asset not found"}, 404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send_asset(STATIC_DIR / "index.html", "text/html; charset=utf-8")
            return
        if path == "/favicon.svg":
            self._send_asset(
                STATIC_DIR / "favicon.svg",
                "image/svg+xml; charset=utf-8",
                cache_control="public, max-age=86400",
            )
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        if path == "/api/health":
            snap = self.collector.latest_snapshot
            self._send_json(
                {
                    "ok": True,
                    "host": HOSTNAME,
                    "model": DEVICE_MODEL,
                    "uptime": round(time.time() - STARTED_AT, 1),
                    "last_sample_ts": snap["ts"] if snap else None,
                    "db_bytes": self.collector._db_size_bytes(),
                }
            )
            return
        if path == "/api/live":
            self.collector.note_client_activity()
            with self.collector.state_lock:
                snap = self.collector.latest_snapshot
            if snap is None:
                self._send_json({"error": "warming up"}, 503)
            else:
                self._send_json(snap)
            return
        if path == "/api/history":
            range_key = qs.get("range", ["1h"])[0]
            self._send_json(self.collector.get_history(range_key))
            return
        if path == "/api/processes":
            mode = qs.get("range", ["now"])[0]
            if mode == "now":
                self.collector.note_client_activity()
            sort_by = qs.get("sort", ["cpu"])[0]
            query = qs.get("q", [""])[0]
            try:
                limit = max(1, min(200, int(qs.get("limit", ["40"])[0])))
            except ValueError:
                limit = 40
            self._send_json(self.collector.get_processes(mode, sort_by, limit, query))
            return
        if path == "/api/snapshot":
            try:
                ts = int(qs.get("ts", ["0"])[0])
            except ValueError:
                self._send_json({"error": "invalid ts"}, 400)
                return
            self._send_json(self.collector.get_snapshot_at(ts))
            return
        self._send_json({"error": "not found"}, 404)


def main() -> None:
    collector = Collector(DB_PATH)
    Handler.collector = collector

    thread = threading.Thread(target=collector.run_loop, name="collector", daemon=True)
    thread.start()

    server = http.server.ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True

    def handle_sig(signum, _frame):
        print(f"[pi-monitor] received signal {signum}, shutting down…", flush=True)
        collector.stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    print(
        f"[pi-monitor] listening on http://{HOST}:{PORT} "
        f"(db={DB_PATH}, interval={SAMPLE_INTERVAL}s, model={DEVICE_MODEL})",
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        collector.stop_event.set()
        thread.join(timeout=5)
        collector.conn.close()


if __name__ == "__main__":
    main()
