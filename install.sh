#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════╗
# ║  Aegis-6 Installer                                          ║
# ║  Raspberry Pi / Debian / Ubuntu                              ║
# ║  Usage: sudo bash install.sh                                 ║
# ╚══════════════════════════════════════════════════════════════╝
set -euo pipefail

# ── Colors & helpers ────────────────────────────────────────────
BOLD='\033[1m'
DIM='\033[2m'
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "  ${GREEN}✓${NC} $*"; }
warn()  { echo -e "  ${YELLOW}!${NC} $*"; }
fail()  { echo -e "  ${RED}✗${NC} $*"; exit 1; }
skip()  { echo -e "  ${DIM}– $*${NC}"; }
step()  { echo -e "\n${BOLD}$*${NC}"; }
ask()   {
    # ask "prompt" default_yes|default_no → sets $REPLY to y or n
    local prompt="$1" default="$2"
    if [[ "$default" == "default_yes" ]]; then
        read -rp "  $prompt [Y/n] " REPLY
        REPLY="${REPLY:-y}"
    else
        read -rp "  $prompt [y/N] " REPLY
        REPLY="${REPLY:-n}"
    fi
    REPLY="${REPLY,,}"  # lowercase
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
PIP_FLAGS="--break-system-packages --quiet"
EXTRAS=""

# ── Banner ──────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}  Aegis-6${NC} — WiFi 6 + BLE Threat Detection"
echo -e "  ${DIM}Installing from ${SCRIPT_DIR}${NC}"

# ── Preflight ───────────────────────────────────────────────────
step "Preflight checks"

# Root
[[ $EUID -eq 0 ]] || fail "Run as root: sudo bash install.sh"
info "Running as root"

# OS
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    info "OS: $PRETTY_NAME"
    if [[ "$ID" != "debian" && "$ID" != "ubuntu" && "$ID" != "raspbian" && "$ID_LIKE" != *"debian"* ]]; then
        warn "Untested OS — this installer targets Debian/Ubuntu/Raspberry Pi OS"
    fi
else
    warn "Cannot detect OS — proceeding anyway"
fi

# Python
if ! command -v python3 &>/dev/null; then
    fail "Python 3 not found. Install python3 first."
fi
PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)
if [[ "$PY_MAJOR" -lt 3 || "$PY_MINOR" -lt 10 ]]; then
    fail "Python 3.10+ required (found $PY_VER)"
fi
info "Python $PY_VER"

# Network (quick check — needed for apt and OUI download)
if ping -c1 -W2 8.8.8.8 &>/dev/null; then
    info "Network reachable"
else
    warn "No network detected — apt install and OUI download may fail"
fi

# ── System packages ─────────────────────────────────────────────
step "System packages"

# Only install what's missing
APT_NEEDED=()
declare -A PKG_MAP=(
    [python3-pip]=pip3
    [python3-dev]=python3-config
    [libpcap-dev]=pcap-config
    [iw]=iw
    [aircrack-ng]=airmon-ng
    [gpsd]=gpsd
    [wget]=wget
)

for pkg in "${!PKG_MAP[@]}"; do
    cmd="${PKG_MAP[$pkg]}"
    if ! command -v "$cmd" &>/dev/null && ! dpkg -s "$pkg" &>/dev/null 2>&1; then
        APT_NEEDED+=("$pkg")
    fi
done

if [[ ${#APT_NEEDED[@]} -gt 0 ]]; then
    info "Installing: ${APT_NEEDED[*]}"
    apt-get update -qq
    apt-get install -y -qq "${APT_NEEDED[@]}" 2>/dev/null
else
    skip "All system packages already installed"
fi

# ── Optional addons ─────────────────────────────────────────────
step "Optional features"
echo -e "  ${DIM}Choose which capabilities to install. You can always add these later"
echo -e "  with: pip install -e \".[hardware,agent,audio]\" --break-system-packages${NC}"
echo ""

# Hardware: WiFi + BLE + GPS
echo -e "  ${CYAN}WiFi/BLE/GPS Hardware${NC}"
echo -e "  ${DIM}Live WiFi monitor-mode capture (scapy), Bluetooth Low Energy"
echo -e "  scanning (bleak), and GPS serial tracking (pyserial/pynmea2)."
echo -e "  Required for live threat detection. Not needed for PCAP replay mode.${NC}"
ask "Install hardware support?" default_yes
if [[ "$REPLY" == "y" ]]; then
    EXTRAS="${EXTRAS:+$EXTRAS,}hardware"
    info "Hardware support selected"
else
    skip "Hardware support skipped"
fi
echo ""

# Agent: AI threat analysis
echo -e "  ${CYAN}AI Agent${NC}"
echo -e "  ${DIM}LLM-powered threat analysis via Ollama (local) or OpenAI-compatible"
echo -e "  API. Reviews alerts, identifies attack patterns, generates situation"
echo -e "  reports. Requires a running Ollama instance or API key.${NC}"
ask "Install AI agent support?" default_no
if [[ "$REPLY" == "y" ]]; then
    EXTRAS="${EXTRAS:+$EXTRAS,}agent"
    info "AI agent selected"
else
    skip "AI agent skipped"
fi
echo ""

# Audio: Hunt mode proximity tones
echo -e "  ${CYAN}Audio Alerts${NC}"
echo -e "  ${DIM}Proximity tones during Hunt Mode — audio pitch changes as you get"
echo -e "  closer to a target device. Requires speakers or headphones.${NC}"
ask "Install audio alerts?" default_no
if [[ "$REPLY" == "y" ]]; then
    EXTRAS="${EXTRAS:+$EXTRAS,}audio"
    # simpleaudio needs libasound2-dev
    if ! dpkg -s libasound2-dev &>/dev/null 2>&1; then
        info "Installing libasound2-dev (audio dependency)..."
        apt-get install -y -qq libasound2-dev 2>/dev/null
    fi
    info "Audio alerts selected"
else
    skip "Audio alerts skipped"
fi
echo ""

# btrpa-scan: BLE RPA resolution + radar GUI
INSTALL_BTRPA=false
echo -e "  ${CYAN}btrpa-scan (BLE Radar)${NC}"
echo -e "  ${DIM}Advanced Bluetooth tracking by HackingDave. Resolves BLE Resolvable"
echo -e "  Private Addresses (RPA) using Identity Resolving Keys (IRKs), provides"
echo -e "  a live BLE radar/map GUI, and enables proximity-based alerts."
echo -e "  Repo: https://github.com/HackingDave/btrpa-scan${NC}"
# Check if already installed
BTRPA_FOUND=""
for p in "$SCRIPT_DIR/btrpa-scan" "$SCRIPT_DIR/../btrpa-scan" "/opt/btrpa-scan" "$HOME/btrpa-scan"; do
    if [[ -f "$p/btrpa-scan.py" ]]; then
        BTRPA_FOUND="$p"
        break
    fi
done
if [[ -n "$BTRPA_FOUND" ]]; then
    skip "Already installed at $BTRPA_FOUND"
else
    ask "Install btrpa-scan?" default_yes
    if [[ "$REPLY" == "y" ]]; then
        INSTALL_BTRPA=true
        info "btrpa-scan selected"
    else
        skip "btrpa-scan skipped"
    fi
fi

# ── Python packages ─────────────────────────────────────────────
step "Python packages"

if [[ -n "$EXTRAS" ]]; then
    INSTALL_SPEC=".[$EXTRAS]"
else
    INSTALL_SPEC="."
fi

info "Installing: pip install -e \"$INSTALL_SPEC\""
pip install -e "$INSTALL_SPEC" $PIP_FLAGS 2>&1 | tail -5
info "Python packages installed"

# ── btrpa-scan ──────────────────────────────────────────────────
if [[ "$INSTALL_BTRPA" == "true" ]]; then
    step "btrpa-scan"
    BTRPA_DIR="$SCRIPT_DIR/btrpa-scan"
    info "Cloning into $BTRPA_DIR..."
    if git clone --depth 1 https://github.com/HackingDave/btrpa-scan.git "$BTRPA_DIR" 2>&1 | tail -2; then
        if [[ -f "$BTRPA_DIR/requirements.txt" ]]; then
            pip install -r "$BTRPA_DIR/requirements.txt" $PIP_FLAGS 2>&1 | tail -3
        fi
        info "btrpa-scan installed"
        info "Aegis-6 will auto-detect it at $BTRPA_DIR"
    else
        warn "btrpa-scan clone failed — install manually later:"
        warn "  git clone https://github.com/HackingDave/btrpa-scan.git"
    fi
fi

# ── Permissions ─────────────────────────────────────────────────
step "Permissions"

if [ -n "${SUDO_USER:-}" ]; then
    if ! groups "$SUDO_USER" | grep -q dialout; then
        usermod -aG dialout "$SUDO_USER"
        info "Added $SUDO_USER to dialout group (GPS serial access)"
        warn "Log out and back in for group change to take effect"
    else
        skip "$SUDO_USER already in dialout group"
    fi
fi

# ── Systemd service ─────────────────────────────────────────────
step "Systemd service"

SERVICE_FILE="/etc/systemd/system/aegis6.service"
if [[ -f "$SERVICE_FILE" ]]; then
    # Check if WorkingDirectory changed (repo moved)
    if grep -q "WorkingDirectory=$SCRIPT_DIR" "$SERVICE_FILE"; then
        skip "Service already installed and up to date"
    else
        warn "Updating service (install path changed)"
    fi
fi

cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Aegis-6 Wireless IDS
After=network.target gpsd.service

[Service]
Type=simple
User=root
WorkingDirectory=$SCRIPT_DIR
ExecStart=/usr/bin/python3 main.py
Restart=on-failure
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable aegis6 --quiet
info "aegis6.service installed and enabled"

# ── Pi-specific tuning ──────────────────────────────────────────
if [[ -f /boot/config.txt ]] || [[ -f /boot/firmware/config.txt ]]; then
    step "Raspberry Pi tuning"
    BOOT_CFG="/boot/config.txt"
    [[ -f /boot/firmware/config.txt ]] && BOOT_CFG="/boot/firmware/config.txt"

    if grep -q "^gpu_mem=" "$BOOT_CFG"; then
        skip "gpu_mem already configured"
    else
        ask "Set gpu_mem=16 to free RAM for packet capture?" default_yes
        if [[ "$REPLY" == "y" ]]; then
            echo "gpu_mem=16" >> "$BOOT_CFG"
            info "gpu_mem=16 added to $BOOT_CFG (takes effect on reboot)"
        else
            skip "gpu_mem unchanged"
        fi
    fi
fi

# ── Validation ──────────────────────────────────────────────────
step "Validation"

ERRORS=0

# Check Python can import core
if python3 -c "import flask, duckdb, yaml, waitress" 2>/dev/null; then
    info "Core packages importable"
else
    warn "Some core packages failed to import — run: pip install -e \".\""
    ERRORS=$((ERRORS + 1))
fi

# Check hardware packages if selected
if [[ "$EXTRAS" == *"hardware"* ]]; then
    if python3 -c "import scapy, bleak, serial, pynmea2" 2>/dev/null; then
        info "Hardware packages importable"
    else
        warn "Some hardware packages failed to import"
        ERRORS=$((ERRORS + 1))
    fi
fi

# Check frontend exists
if [[ -f "$SCRIPT_DIR/web/frontend/dist/index.html" ]]; then
    info "Frontend build present"
else
    warn "Frontend build missing — dashboard will not load"
    warn "Run: cd web/frontend && bash setup.sh"
    ERRORS=$((ERRORS + 1))
fi

# Check main.py can be parsed
if python3 -c "import py_compile; py_compile.compile('main.py', doraise=True)" 2>/dev/null; then
    info "main.py parses cleanly"
else
    warn "main.py has syntax errors"
    ERRORS=$((ERRORS + 1))
fi

# ── Summary ─────────────────────────────────────────────────────
IP_ADDR=$(hostname -I 2>/dev/null | awk '{print $1}')
IP_ADDR="${IP_ADDR:-localhost}"

echo ""
if [[ $ERRORS -eq 0 ]]; then
    echo -e "  ${GREEN}${BOLD}Installation complete.${NC}"
else
    echo -e "  ${YELLOW}${BOLD}Installation complete with $ERRORS warning(s).${NC}"
fi

echo ""
echo -e "  ${BOLD}Next steps:${NC}"
echo ""
echo -e "    ${BOLD}1.${NC} Start Aegis-6:"
echo -e "       ${CYAN}sudo python3 main.py${NC}              manual (foreground)"
echo -e "       ${CYAN}sudo systemctl start aegis6${NC}       service (background)"
echo ""
echo -e "    ${BOLD}2.${NC} Open the dashboard to run the setup wizard:"
echo -e "       ${CYAN}http://${IP_ADDR}:5000${NC}"
echo ""
echo -e "    ${BOLD}3.${NC} The wizard will detect your hardware and configure"
echo -e "       WiFi monitor mode, BLE, and GPS automatically."
echo ""
echo -e "  ${DIM}Config, OUI vendor database, and DuckDB are created on first run.${NC}"
echo -e "  ${DIM}Logs:  sudo journalctl -u aegis6 -f${NC}"
echo -e "  ${DIM}Stop:  sudo systemctl stop aegis6${NC}"
echo ""
