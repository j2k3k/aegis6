# Aegis-6 Deployment Guide

## Prerequisites

### Hardware
- WiFi adapter supporting monitor mode (recommended: Alfa AWUS036AXML for WiFi 6E)
- BLE adapter (any HCI-compatible USB dongle or built-in)
- GPS receiver (USB serial) — optional but recommended for mobile deployments
- Directional antenna — optional, required for Hunt Mode bearing estimation

### Software
- Linux (tested on Raspberry Pi OS, Ubuntu 22.04+, Kali)
- Python 3.10+

## Quick Start

```bash
git clone <repo-url> /opt/aegis6
cd /opt/aegis6
sudo bash install.sh
sudo python3 main.py
```

The installer handles system packages, Python dependencies (with optional addon selection), systemd service, and permissions. The frontend is pre-built and ships with the repo.

On first run, Aegis-6 automatically creates `aegis6.yaml` (config) and downloads the OUI vendor database. The setup wizard in the dashboard will detect your hardware and configure WiFi monitor mode.

Dashboard: `http://<your-ip>:5000`

## Configuration

`aegis6.yaml` is created automatically on first run with sensible defaults. Key settings:

```yaml
# ── Interfaces ──────────────────────────────────────
wifi_interface: wlan1mon     # Monitor-mode interface
ble_interface: hci0          # BLE adapter
gps_enabled: true            # Enable GPS polling

# ── Security ────────────────────────────────────────
api_key: ""                  # Set for non-localhost deployments
api_rate_limit: 10           # Requests/sec per IP (0 = disable)
api_rate_burst: 30           # Burst allowance

# ── Web ─────────────────────────────────────────────
web_host: 127.0.0.1          # Use 0.0.0.0 for LAN access
web_port: 5000
deployment_environment: corporate  # or: conference, field_ops, home_lab
```

## Monitor Mode Setup

The Setup Wizard (dashboard) auto-configures monitor mode, or manually:

```bash
sudo airmon-ng check kill    # Kill interfering processes
sudo airmon-ng start wlan1   # Creates wlan1mon
```

Set the monitor interface name in `aegis6.yaml` as `wifi_interface`.

## Production Deployment

### Systemd Service

The installer creates and enables the service automatically. To manage it:

```bash
sudo systemctl start aegis6    # Start
sudo systemctl stop aegis6     # Stop
sudo systemctl status aegis6   # Check status
sudo journalctl -u aegis6 -f   # Follow logs
```

### Security Checklist

1. **Set an API key** in `aegis6.yaml` — without this, anyone on the network can control Aegis-6
2. **Bind to localhost** if only accessing from the same machine (`web_host: 127.0.0.1`)
3. **Use a reverse proxy** (nginx/caddy) with TLS for remote access
4. **Firewall** — only expose port 5000 to trusted networks
5. **Verify rate limiting** is enabled (default: 10 req/s)

### Reverse Proxy (nginx)

```nginx
server {
    listen 443 ssl;
    server_name aegis6.local;

    ssl_certificate /etc/ssl/aegis6.crt;
    ssl_certificate_key /etc/ssl/aegis6.key;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_buffering off;          # Required for SSE
        proxy_read_timeout 86400s;    # Keep SSE alive
    }
}
```

### Raspberry Pi Notes

- Use a USB 3.0 hub for WiFi + BLE + GPS adapters (power draw)
- The installer offers to set `gpu_mem=16` to maximize RAM
- Consider a heatsink — sustained packet capture generates heat
- Use an external antenna via pigtail for better range

## Optional Features

The installer prompts for these during setup. To add them later:

```bash
# WiFi/BLE/GPS hardware capture
sudo pip install -e ".[hardware]" --break-system-packages

# AI-powered threat analysis (requires Ollama or OpenAI-compatible API)
sudo pip install -e ".[agent]" --break-system-packages

# Hunt Mode audio proximity tones
sudo pip install -e ".[audio]" --break-system-packages

# btrpa-scan — BLE radar, RPA resolution, proximity alerts
git clone https://github.com/HackingDave/btrpa-scan.git
pip install -r btrpa-scan/requirements.txt --break-system-packages

# Everything (Python packages)
sudo pip install -e ".[dev]" --break-system-packages
```

## Database

Aegis-6 uses DuckDB (file-based, single-writer). Created automatically on first run.

- Location: `aegis6_recon.db` in the working directory
- Backup: copy the file while Aegis-6 is stopped
- Reset: delete the file and restart, or run `sudo python3 main.py --fresh`
- Export: use `/api/export/csv` for signal data, or DuckDB CLI for custom queries

## Troubleshooting

### "No monitor interface found"
- Run `iwconfig` or `iw dev` to check interface names
- Ensure `airmon-ng start <interface>` completed successfully
- Check for interfering processes: `airmon-ng check`

### "Database health check failed"
- Check disk space — DuckDB needs write access
- Verify the working directory is writable
- Check write queue depth in `/api/diagnostics` — if >1000, writes are backing up

### High CPU usage
- Reduce `autoencoder_check_interval` (less frequent checks)
- Mute noisy OUI prefixes via `/api/oui/mute`
- Mute known SSIDs via `/api/ssid/mute`
- Check channel scheduler — lock to a single channel if not scanning

### OOM on Raspberry Pi
- Reduce DuckDB signal retention (default keeps all)
- Consider increasing swap: `sudo dphys-swapfile swapoff && sudo nano /etc/dphys-swapfile`

## Updating

```bash
cd /opt/aegis6
git pull
sudo bash install.sh           # Re-run — idempotent, skips what's done
sudo systemctl restart aegis6
```

Database migrations run automatically on startup.
