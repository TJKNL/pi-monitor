# pi-monitor

Lightweight, zero-dependency Raspberry Pi resource monitor and web dashboard.

Uses only the Python 3 standard library (`sqlite3`, `http.server`, `/proc`, `/sys`, and optional `vcgencmd`) plus a single self-contained HTML/Canvas UI (no build step, no external CDNs).

## Requirements

- **Linux** (works on Raspberry Pi OS and other Linux hosts reading `/proc` and `/sys`)
- **Python 3.10+** (zero third-party runtime dependencies)
- **Optional:** `vcgencmd` (Raspberry Pi power/thermal throttle status; hidden automatically when unavailable)

## Quick start

### Run directly from a checkout (no install needed)

```bash
git clone https://github.com/TJKNL/pi-monitor.git
cd pi-monitor
python3 monitor.py
```

Or run as a module:

```bash
python3 -m pi_monitor
```

### Run or install with `uv`

```bash
# Run directly without cloning
uvx --from git+https://github.com/TJKNL/pi-monitor pi-monitor

# Or run from a local checkout
uv run pi-monitor
```

Open `http://localhost:8099` (or `http://<host-ip>:8099`).

## Features

- **System telemetry over time:** CPU % (total, user, system, iowait, per-core bars), Memory & Cached & Swap, SoC temperature, optional `vcgencmd get_throttled` power/thermal flags, Load 1/5/15m, root disk usage + I/O throughput, and network RX/TX rates.
- **Process tracking:** Live process list with both total-system CPU % and single-core CPU % (matching `htop`), RAM %, thread/state count, search filter, and expandable sanitized command lines. Uses adaptive scanning (every 5s while viewing, every 30s when idle) and caches per-process metadata by `(pid, starttime, comm)` to keep overhead low.
- **Historical spike investigation:** Saves top-process snapshots every 30s so you can view **Top Hogs** over a range (`15m`–`24h`) or **click any point on any chart** to inspect what was running at that timestamp.
- **SD-card friendly storage:** SQLite WAL mode with batched flushes and automatic retention pruning:
  - Raw 5s samples: 24 hours
  - 1-minute rollups (with max spikes): 14 days
  - Process snapshots (every 30s): 24 hours

## Configuration (environment variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | Bind address (set `127.0.0.1` for local-only) |
| `PORT` | `8099` | HTTP server port |
| `SAMPLE_INTERVAL` | `5` | System sample interval in seconds (min `2`) |
| `PROC_HISTORY_INTERVAL` | `30` | Process snapshot persistence interval in seconds (min `10`) |
| `FLUSH_INTERVAL` | `60` | SQLite batch commit interval in seconds |
| `DB_PATH` | `$XDG_DATA_HOME/pi-monitor/metrics.db` (fallback `~/.local/share/pi-monitor/metrics.db`) | SQLite database path |
| `RAW_RETENTION_SEC` | `86400` | Raw sample retention (seconds) |
| `ROLLUP_RETENTION_SEC` | `1209600` | 1-minute rollup retention (seconds) |
| `PROC_RETENTION_SEC` | `86400` | Process snapshot retention (seconds) |

## API endpoints (read-only)

- `GET /api/health` — daemon status, last sample timestamp, DB size
- `GET /api/live` — latest snapshot (system, cores, interfaces, throttle, daemon stats)
- `GET /api/history?range=15m|1h|6h|24h|7d|14d` — downsampled time-series points
- `GET /api/processes?range=now|15m|1h|6h|24h&sort=cpu|mem|name&limit=40&q=` — live or aggregated top consumers
- `GET /api/snapshot?ts=<unix_ts>` — nearest stored process snapshot

## systemd user service

The included `pi-monitor.service` assumes the repo lives at `~/pi-monitor`. Edit `WorkingDirectory` and `ExecStart` if you cloned it elsewhere (or installed the `pi-monitor` script via `uv tool install`).

```bash
mkdir -p ~/.config/systemd/user
cp pi-monitor.service ~/.config/systemd/user/pi-monitor.service
systemctl --user daemon-reload
systemctl --user enable --now pi-monitor.service
systemctl --user status pi-monitor.service
```

Logs: `journalctl --user -u pi-monitor.service -f`

## Development & testing

Zero-dependency unit tests (stdlib `unittest`):

```bash
python3 -m unittest discover -s tests -v
```

With `uv` (lint, pytest, build):

```bash
uv sync --locked
uv run ruff check .
uv run pytest
```

## Security notes

- Read-only telemetry only (no shell, no kill/restart controls).
- Binds to `0.0.0.0:8099` by default with no auth (same trust level as LAN/Tailscale services). Set `HOST=127.0.0.1` in the unit file if you want localhost-only access.
- Common secret flags (`--token`, `--api-key`, `PASSWORD=`, etc.) and long opaque tokens are redacted from displayed command lines.

## License

MIT — see [LICENSE](LICENSE).
