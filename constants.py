"""
Shared constants for Aegis-6.

Centralizes magic numbers previously scattered across handlers, engines,
and web modules. Import from here instead of hardcoding values.
"""

# ── Signal strength defaults ──────────────────────────────────────
DEFAULT_RSSI_DBM = -100      # Default when dBm_AntSignal is absent
MIN_RSSI_DBM = -120          # Floor clamp for valid dBm range
MAX_RSSI_DBM = -1            # Ceiling clamp for valid dBm range

# ── PCAP rotation ─────────────────────────────────────────────────
PCAP_ROTATION_PACKET_THRESHOLD = 1000  # Check rotation every N packets

# ── Flood detection windows ───────────────────────────────────────
FLOOD_DETECTION_WINDOW_SECS = 30       # Sliding window for deauth/disassoc/assoc floods
KRACK_DETECTION_WINDOW_SECS = 30       # Window for KRACK replay counter analysis

# ── Kr00k tracker limits ──────────────────────────────────────────
KROOK_TRACKER_MAX_SIZE = 200           # Max entries before trimming
KROOK_TRACKER_TRIM_SIZE = 100          # Keep last N entries after trim

# ── Alert cooldowns ───────────────────────────────────────────────
ROGUE_MESH_ALERT_COOLDOWN_SECS = 120   # Cooldown between ROGUE_MESH alerts

# ── WiFi sniffer retry ────────────────────────────────────────────
SNIFFER_MAX_RETRIES = 30               # ~5 minutes with backoff
SNIFFER_BASE_DELAY_SECS = 2            # Starting retry delay
SNIFFER_MAX_BACKOFF_SECS = 30          # Cap exponential backoff

# ── Channel hopper retry ──────────────────────────────────────────
CHANNEL_HOPPER_MAX_RETRIES = 20
CHANNEL_HOPPER_BASE_DELAY_SECS = 2
CHANNEL_HOPPER_MAX_BACKOFF_SECS = 30

# ── Data handler ──────────────────────────────────────────────────
GATEWAY_CANDIDATES_MAX_SIZE = 500      # Cap to prevent unbounded growth

# ── Rate limiting (web) ───────────────────────────────────────────
DEFAULT_API_RATE_LIMIT_RPS = 10        # Requests per second per IP
DEFAULT_API_RATE_BURST = 30            # Burst allowance
RATE_LIMITER_PRUNE_INTERVAL = 500      # Prune stale buckets every N requests
RATE_LIMITER_PRUNE_MAX_AGE_SECS = 300  # Remove entries older than this

# ── Upload limits ─────────────────────────────────────────────────
DEFAULT_PCAP_MAX_UPLOAD_MB = 500       # Max PCAP upload size
