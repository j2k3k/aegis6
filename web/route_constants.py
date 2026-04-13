"""
Aegis-6 Route Constants — shared named constants for web route handlers.

Constants that are specific to a single route file should stay in that file.
Only constants used by 2+ route files belong here.
"""

# ── Pagination ────────────────────────────────────────────────────────────
MAX_PAGINATION_LIMIT = 1000
DEFAULT_PAGINATION_LIMIT = 100
MAX_OFFSET = 100000          # prevent OOM from absurd offsets

# ── Export Limits ─────────────────────────────────────────────────────────
DEFAULT_EXPORT_LIMIT = 10000
MAX_EXPORT_LIMIT = 50000

# ── WiFi Channel Boundaries ──────────────────────────────────────────────
WIFI_2G_CHANNEL_MAX = 14     # channels 1-14 = 2.4 GHz
WIFI_5G_CHANNEL_MAX = 177    # channels 15-177 = 5 GHz
WIFI_6G_CHANNEL_MAX = 233    # channels up to 233 = 6 GHz
DEFAULT_FREQ_2G_MHZ = 2437   # center of channel 6 (default fallback)

# ── RF / Physics ──────────────────────────────────────────────────────────
FT_TO_METERS = 0.3048
BLE_REF_RSSI = -59           # reference RSSI at 1 meter for BLE
BLE_PATH_LOSS_EXP = 20.0     # path loss exponent for BLE distance formula

# ── Security Scoring ─────────────────────────────────────────────────────
SECURITY_SCORE_BASE = 100
SECURITY_SCORE_MIN = 0
SECURITY_SCORE_MAX = 100
PENALTY_OPEN_NETWORK = 40    # all APs open = -40 points
PENALTY_WEP_NETWORK = 30     # all APs WEP = -30 points
PENALTY_NO_MFP = 15          # no MFP = -15 points
PENALTY_NO_SETUP = 15        # < 3 authorized devices = -15 points
MIN_AUTHORIZED_FOR_SETUP = 3

# ── String Length Limits ─────────────────────────────────────────────────
MAX_SSID_LENGTH = 64
MAX_VENDOR_LENGTH = 64
MAX_REASON_LENGTH = 128
MAX_NOTE_LENGTH = 2000
MAX_TITLE_LENGTH = 200
MAX_DESC_LENGTH = 2000
MAX_DEVICE_NAME_LENGTH = 128
MAX_BASELINE_NAME_LENGTH = 64

# ── Display Limits ───────────────────────────────────────────────────────
TOP_VENDORS_DISPLAY = 10
DISTANCE_MAP_DISPLAY = 50
MAX_SERVICES_DISPLAY = 5

# ── OUI ──────────────────────────────────────────────────────────────────
MIN_OUI_SEARCH_LENGTH = 2
MAX_OUI_SEARCH_LENGTH = 64   # DoS guard: cap query length before full-table scan
MAX_OUI_SEARCH_RESULTS = 25
OUI_PREFIX_MIN_LENGTH = 6

# ── Time Constants ───────────────────────────────────────────────────────
SECONDS_PER_DAY = 86400
THRESHOLD_VALUE_MIN = 1
THRESHOLD_VALUE_MAX = 86400  # 24 hours in seconds

# ── Learning ─────────────────────────────────────────────────────────────
LEARNING_DURATION_DEFAULT = 120  # seconds
LEARNING_DURATION_MIN = 30
LEARNING_DURATION_MAX = 600

# ── Deauth Reason Codes ─────────────────────────────────────────────────
SUSPICIOUS_DEAUTH_CODES = [6, 7]

# ── Agent ────────────────────────────────────────────────────────────────
MAX_CONCURRENT_AGENT_STREAMS = 3

# ── Hardware Diagnostics ─────────────────────────────────────────────────
DIAG_CACHE_TTL = 5           # seconds
CMD_TIMEOUT = 3              # seconds for subprocess calls
ERROR_MSG_TRUNCATE = 200     # max chars for error messages
IFACE_NAME_TRUNCATE = 20     # max chars for interface names

# ── PCAP ─────────────────────────────────────────────────────────────────
PCAP_LIST_MAX_FILES = 200
PCAP_SNIFF_THRESHOLD = 50    # files under this count get traffic-type sniffing
PCAP_SNIFF_MAX_PACKETS = 200

# ── Health ───────────────────────────────────────────────────────────────
WRITE_QUEUE_DEGRADED_THRESHOLD = 1000

# ── Investigation Query Limits ──────────────────────────────────────────
INVESTIGATION_ALERTS_QUERY_LIMIT = 50
INVESTIGATION_EVENT_QUERY_LIMIT = 20       # cross-protocol, rotations, countermeasures
INVESTIGATION_ANOMALY_QUERY_LIMIT = 10     # adversarial, RSN changes
INVESTIGATION_ITEMS_QUERY_LIMIT = 100
INVESTIGATION_TIMELINE_QUERY_LIMIT = 100
INVESTIGATION_NOTES_EXPORT_LIMIT = 50
INVESTIGATION_ALERTS_EXPORT_MAX = 100

# ── Investigation Report HTML Truncation ────────────────────────────────
HTML_DETAIL_TRUNCATE = 120
HTML_DATA_TRUNCATE = 200
HTML_ALERT_TRUNCATE = 200

# ── Auto-Investigation Defaults ─────────────────────────────────────────
AUTO_INVESTIGATION_LOOKBACK_MINUTES = 30
AUTO_INVESTIGATION_COOLDOWN_MINUTES = 60
AUTO_INVESTIGATION_MIN_ALERTS = 5
AUTO_INVESTIGATION_MIN_SEVERITY = "high"
AUTO_INVESTIGATION_TOP_DEVICES = 10

# ── Device Detail ────────────────────────────────────────────────────────
DEVICE_ALERTS_QUERY_LIMIT = 20
MAX_SSIDS_PER_DEVICE = 10
MAX_TAG_LENGTH = 50

# ── Geographic Bounds (WGS84) ───────────────────────────────────────────
LAT_MIN = -90
LAT_MAX = 90
LON_MIN = -180
LON_MAX = 180
