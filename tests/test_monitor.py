"""Unit tests for pi-monitor helpers, SQLite storage, and static assets."""

from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from pi_monitor import server


class TestHelpers(unittest.TestCase):
    def test_redact_cmdline_flags_and_env(self) -> None:
        raw = "app --token abc123 --api-key=xyz789 PASSWORD=supersecret /usr/bin/python3"
        out = server.redact_cmdline(raw)
        self.assertNotIn("abc123", out)
        self.assertNotIn("xyz789", out)
        self.assertNotIn("supersecret", out)
        self.assertIn("--token [REDACTED]", out)
        self.assertIn("--api-key=[REDACTED]", out)
        self.assertIn("PASSWORD=[REDACTED]", out)
        self.assertIn("/usr/bin/python3", out)

    def test_redact_cmdline_long_opaque_token(self) -> None:
        opaque = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
        path = "/usr/local/bin/worker.py"
        out = server.redact_cmdline(f"worker {opaque} {path}")
        self.assertNotIn(opaque, out)
        self.assertIn("[REDACTED]", out)
        self.assertIn(path, out)

    def test_redact_cmdline_truncation(self) -> None:
        out = server.redact_cmdline("x " * 200, max_len=40)
        self.assertEqual(len(out), 40)
        self.assertTrue(out.endswith("…"))

    def test_decode_throttle(self) -> None:
        self.assertEqual(
            server.decode_throttle(None),
            {"raw": None, "active": [], "past": [], "ok": True},
        )
        ok = server.decode_throttle(0)
        self.assertEqual(ok["raw"], "0x0")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["active"], [])
        self.assertEqual(ok["past"], [])

        active = server.decode_throttle(0x1 | 0x4)
        self.assertFalse(active["ok"])
        self.assertIn("Under-voltage now", active["active"])
        self.assertIn("Throttled now", active["active"])
        self.assertEqual(active["past"], [])

        past = server.decode_throttle(0x10000 | 0x80000)
        self.assertFalse(past["ok"])
        self.assertEqual(past["active"], [])
        self.assertIn("Under-voltage occurred", past["past"])
        self.assertIn("Soft temp limit occurred", past["past"])

    def test_friendly_proc_name(self) -> None:
        self.assertEqual(
            server.friendly_proc_name("python3", "python3 -m http.server 8000"),
            "http.server (py)",
        )
        self.assertEqual(
            server.friendly_proc_name("python3", "/usr/bin/python3 /opt/app/worker.py --flag"),
            "worker.py (py)",
        )
        self.assertEqual(
            server.friendly_proc_name("node", "node /srv/web/index.js"),
            "web/index.js (node)",
        )
        self.assertEqual(
            server.friendly_proc_name("MainThread", "/usr/bin/node /opt/my-svc/dist/index.js --port 3000"),
            "my-svc/index.js (mt)",
        )
        self.assertEqual(
            server.friendly_proc_name("python3", "/usr/bin/python3 /opt/my-api/src/main.py"),
            "my-api/main.py (py)",
        )
        self.assertEqual(
            server.friendly_proc_name("MainThread", "/usr/local/bin/my-daemon --serve"),
            "my-daemon",
        )
        self.assertEqual(
            server.friendly_proc_name("MainThread", "node /srv/app/server.mjs"),
            "server.mjs (mt)",
        )
        self.assertEqual(server.friendly_proc_name("node", "node index.js"), "index.js (node)")
        self.assertEqual(server.friendly_proc_name("sshd", ""), "sshd")
        self.assertEqual(server.friendly_proc_name("dbus-daemon", "dbus-daemon --system"), "dbus-daemon")

    def test_static_dashboard_exists(self) -> None:
        html_path = server.STATIC_DIR / "index.html"
        self.assertTrue(html_path.is_file(), f"Missing dashboard asset: {html_path}")
        html = html_path.read_text(encoding="utf-8")
        self.assertIn("<canvas", html)
        self.assertIn('href="/favicon.svg"', html)
        favicon_path = server.STATIC_DIR / "favicon.svg"
        self.assertTrue(favicon_path.is_file(), f"Missing favicon asset: {favicon_path}")
        self.assertIn("<svg", favicon_path.read_text(encoding="utf-8"))


class TestCollectorStorage(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "metrics.db"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _make_sample(self, ts: int, cpu: float = 10.0, temp: float = 50.0) -> dict:
        return {
            "ts": ts,
            "cpu": cpu,
            "cpu_user": cpu * 0.7,
            "cpu_sys": cpu * 0.3,
            "cpu_iowait": 0.0,
            "mem_used": 1000,
            "mem_avail": 2000,
            "mem_cached": 500,
            "mem_total": 3000,
            "swap_used": 0,
            "swap_total": 1000,
            "load1": 0.5,
            "load5": 0.4,
            "load15": 0.3,
            "temp": temp,
            "disk_used": 100,
            "disk_total": 1000,
            "disk_r_bps": 10.0,
            "disk_w_bps": 20.0,
            "net_rx_bps": 30.0,
            "net_tx_bps": 40.0,
            "throttled": 0,
            "procs_total": 100,
            "procs_running": 2,
        }

    def test_init_db_drops_legacy_index_and_keeps_proc_ts(self) -> None:
        legacy = sqlite3.connect(str(self.db_path))
        legacy.execute(
            """
            CREATE TABLE proc_samples (
                ts INTEGER NOT NULL, pid INTEGER NOT NULL, name TEXT NOT NULL,
                comm TEXT NOT NULL, user TEXT NOT NULL, cmdline TEXT NOT NULL,
                cpu REAL NOT NULL, cpu_core REAL NOT NULL, mem_bytes INTEGER NOT NULL,
                mem_pct REAL NOT NULL, state TEXT NOT NULL, threads INTEGER NOT NULL
            )
            """
        )
        legacy.execute("CREATE INDEX idx_proc_name_ts ON proc_samples(name, ts)")
        legacy.commit()
        legacy.close()

        collector = server.Collector(self.db_path)
        try:
            indexes = {
                r[0]
                for r in collector.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='proc_samples'"
                )
            }
            self.assertIn("idx_proc_ts", indexes)
            self.assertNotIn("idx_proc_name_ts", indexes)
        finally:
            collector.conn.close()

    def test_get_snapshot_at_nearest_and_uses_covering_index(self) -> None:
        collector = server.Collector(self.db_path)
        try:
            self.assertIsNone(collector.get_snapshot_at(100)["matched_ts"])
            rows = [
                (100, 1, "alpha", "alpha", "root", "alpha", 12.0, 48.0, 1024, 1.0, "S", 1),
                (130, 2, "beta", "beta", "root", "beta", 25.0, 100.0, 2048, 2.0, "R", 2),
                (160, 3, "gamma", "gamma", "root", "gamma", 5.0, 20.0, 512, 0.5, "S", 1),
            ]
            collector.conn.executemany(
                "INSERT INTO proc_samples VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            collector.conn.commit()

            self.assertEqual(collector.get_snapshot_at(100)["matched_ts"], 100)
            self.assertEqual(collector.get_snapshot_at(112)["matched_ts"], 100)
            self.assertEqual(collector.get_snapshot_at(118)["matched_ts"], 130)
            self.assertEqual(collector.get_snapshot_at(118)["diff_sec"], 12)
            self.assertEqual(collector.get_snapshot_at(200)["matched_ts"], 160)
            self.assertEqual(collector.get_snapshot_at(50)["matched_ts"], 100)

            plan_rows = collector.conn.execute(
                "EXPLAIN QUERY PLAN SELECT ts FROM proc_samples WHERE ts <= ? ORDER BY ts DESC LIMIT 1",
                (120,),
            ).fetchall()
            plan_text = " ".join(str(r[-1]) for r in plan_rows)
            self.assertIn("COVERING INDEX idx_proc_ts", plan_text)
        finally:
            collector.conn.close()

    def test_rollups_and_history_merge(self) -> None:
        collector = server.Collector(self.db_path)
        try:
            now_min = (int(time.time()) // 60) * 60
            s1 = self._make_sample(now_min - 120, cpu=10.0, temp=48.0)
            s2 = self._make_sample(now_min - 110, cpu=30.0, temp=54.0)
            s3 = self._make_sample(now_min - 60, cpu=20.0, temp=50.0)
            collector._accumulate_rollup(s1)
            collector._accumulate_rollup(s2)
            collector._accumulate_rollup(s3)
            collector._finalize_rollup_bucket()
            collector._pending_samples.extend([s1, s2])
            collector.flush()

            rollups = collector.conn.execute(
                "SELECT ts, cpu, cpu_max, temp, temp_max, n FROM samples_1m ORDER BY ts ASC"
            ).fetchall()
            self.assertEqual(len(rollups), 2)
            self.assertEqual(rollups[0]["cpu"], 20.0)
            self.assertEqual(rollups[0]["cpu_max"], 30.0)
            self.assertEqual(rollups[0]["temp"], 51.0)
            self.assertEqual(rollups[0]["temp_max"], 54.0)
            self.assertEqual(rollups[0]["n"], 2)

            collector.recent_samples.append(s3)
            hist = collector.get_history("15m")
            self.assertEqual(hist["source"], "raw")
            self.assertEqual([p["ts"] for p in hist["points"]], [s1["ts"], s2["ts"], s3["ts"]])
        finally:
            collector.conn.close()

    def test_missing_vcgencmd_returns_none(self) -> None:
        collector = server.Collector(self.db_path)
        try:
            self.assertIsNone(collector._throttle_mask)
            with mock.patch("pi_monitor.server.subprocess.run", side_effect=FileNotFoundError):
                self.assertIsNone(collector._poll_throttle(100.0))
                self.assertFalse(collector._vcgencmd_available)
                # Subsequent calls short-circuit without spawning subprocess.
                self.assertIsNone(collector._poll_throttle(200.0))
        finally:
            collector.conn.close()


if __name__ == "__main__":
    unittest.main()
