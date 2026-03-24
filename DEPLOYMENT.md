# Aegis-6 Deployment Guide

## Prerequisites

### Hardware
- WiFi adapter supporting monitor mode (recommended: Alfa AWUS036ACHM or similar with `mt76` driver for WiFi 6 HE capture)
- BLE adapter (any HCI-compatible USB dongle or built-in)
- GPS receiver (USB, connected via GPSD) — optional but recommended for mobile deployments
- Directional antenna — optional, required for Hunt Mode bearing estimation

### Software
- Linux (tested on Ubuntu 22.04+, Kali, Raspberry Pi OS)
- Python 3.10+
- Node.js 18+ (for frontend build)
- `aircrack-ng` suite (for `airmon-ng` monitor mode management)
- `gpsd` (if using GPS)
- `bluetoothctl` / `hcitool` (for BLE)

## Quick Start

```bash
# Clone and install Python dependencies
git clone <repo-url> aegis6
cd aegis6
pip install -r requirements.txt

# Build frontend
cd web/frontend
npm install
npm run build
cd ../..

# Create config
cp aegis6.example.yaml aegis6.yaml
# Edit aegis6.yaml with your interface names

# Start (requires root for monitor mode)
sudo python main.py
```

Dashboard available at `http://localhost:5000`

## Configuration

Edit `aegis6.yaml`:

```yaml
# ── Interfaces ──────────────────────────────────────
wifi_interface: wlan1mon     # Monitor-mode interface (or base: wlan1)
ble_interface: hci0          # BLE adapter
gps_enabled: true            # Enable GPS polling

# ── Security ────────────────────────────────────────
api_key: "change-me-in-production"   # REQUIRED for non-localhost
api_rate_limit: 10           # Requests/sec per IP (0 = disable)
api_rate_burst: 30           # Burst allowance

# ── Detection Tuning ────────────────────────────────
autoencoder_check_interval: 30       # Seconds between environment checks
autoencoder_epochs: 100              # Training epochs
autoencoder_adaptive_threshold: true # EWMA-based threshold adjustment
adversarial_analysis_interval: 15    # Seconds between adversarial scans
adversarial_threshold: 40            # Score threshold (0-100)

# ── Web ─────────────────────────────────────────────
web_port: 5000
web_host: 0.0.0.0            # Use 127.0.0.1 for localhost-only
```

## Monitor Mode Setup

Aegis-6 can auto-configure monitor mode via the Setup Wizard (accessible from the dashboard), or manually:

```bash
# Using airmon-ng
sudo airmon-ng check kill    # Kill interfering processes
sudo airmon-ng start wlan1   # Creates wlan1mon

# Or using iw directly
sudo ip link set wlan1 down
sudo iw wlan1 set type monitor
sudo ip link set wlan1 up
```

Set the monitor interface name in `aegis6.yaml` as `wifi_interface`.

## Production Deployment

### Systemd Service

Create `/etc/systemd/system/aegis6.service`:
```ini
[Unit]
Description=Aegis-6 Wireless IDS
After=network.target gpsd.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/aegis6
ExecStart=/usr/bin/python3 main.py
Restart=on-failure
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable aegis6
sudo systemctl start aegis6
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
- Set `gpu_mem=16` in `/boot/config.txt` to maximize RAM
- Consider a heatsink — sustained packet capture generates heat
- Use an external antenna via pigtail for better range

## Database

Aegis-6 uses DuckDB (file-based, single-writer). The database file is created automatically on first run.

- Location: `aegis6.duckdb` in the working directory
- Backup: copy the file while Aegis-6 is stopped
- Reset: delete the file and restart
- Export: use `/api/export/csv` for signal data, or DuckDB CLI for custom queries

## Troubleshooting

### "No monitor interface found"
- Run `iwconfig` or `iw dev` to check interface names
- Ensure `airmon-ng start <interface>` completed successfully
- Check for interfering processes: `airmon-ng check`

### "Database health check failed"
- Check disk space — DuckDB needs write access
- Verify the working directory is writable
- Check write queue depth in `/api/health` — if >1000, writes are backing up

### High CPU usage
- Reduce `autoencoder_check_interval` (less frequent checks)
- Mute noisy OUI prefixes via `/api/oui/mute`
- Mute known SSIDs via `/api/ssid/mute`
- Check channel scheduler — lock to a single channel if not scanning

### OOM on Raspberry Pi
- Reduce DuckDB signal retention (default keeps all)
- Run test suite file-by-file (full suite OOMs in one process)
- Consider increasing swap: `sudo dphys-swapfile swapoff && sudo nano /etc/dphys-swapfile`

## Updating

```bash
cd /opt/aegis6
git pull
pip install -r requirements.txt
cd web/frontend && npm install && npm run build && cd ../..
sudo systemctl restart aegis6
```

Database migrations run automatically on startup.
