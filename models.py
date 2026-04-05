"""
Aegis-6 Data Models

CRITICAL FIX: DeviceState field names are now canonical across the entire
codebase. Previous names (signals, ssids, channels) caused silent
AttributeError failures in wifi_handler, rules_engine, and routes.

Canonical names:
    signal_history  (was: signals)
    ssids_probed    (was: ssids)
    channels_seen   (was: channels)

Also added missing fields referenced by wifi_handler, rules_engine,
routes, and correlation: last_anomaly, last_ssid, channel_history,
burst_log, device_type.

TransmitEvent: added signal_dbm field (wifi_handler passes it).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Optional, Set, List, Tuple, Any
from collections import deque


# ═══════════════════════════════════════════════════════════════════
#  Signal / Alert Records (DB-bound)
# ═══════════════════════════════════════════════════════════════════

@dataclass
class SignalRecord:
    timestamp: float
    bssid: str
    ssid: str
    vendor: str
    signal_dbm: int
    dist_ft: float
    jitter_ms: float
    entropy: float
    anomaly_type: str
    lat: Optional[float]
    lon: Optional[float]
    channel: int
    frequency: int
    frame_type: str
    he_capable: bool = False
    security: str = "OPEN"
    device_type: str = "WIFI"
    mfp_capable: bool = False
    is_randomized_mac: bool = False


@dataclass
class AlertRecord:
    timestamp: float
    bssid: str
    anomaly_type: str
    severity: str
    details: str = ""
    channel: int = 0  # Channel where the alert was observed


# ═══════════════════════════════════════════════════════════════════
#  In-Memory Device State
# ═══════════════════════════════════════════════════════════════════

@dataclass
class DeviceState:
    """
    Per-device state held in memory (state.device_history[bssid]).

    Field names are canonical — every module uses these exact names:
        signal_history, ssids_probed, channels_seen
    """
    first_seen: float
    last_seen: float

    # ── Signal tracking ──────────────────────────────────────────
    times: deque = field(default_factory=lambda: deque(maxlen=200))
    signal_history: deque = field(default_factory=lambda: deque(maxlen=200))

    # ── Identity ─────────────────────────────────────────────────
    ssids_probed: Set[str] = field(default_factory=set)
    last_ssid: str = ""                # most recent SSID (for quick access)
    vendor: str = "Unknown"
    security: str = "OPEN"
    he_capable: bool = False
    mfp_capable: bool = False
    device_type: str = "WIFI"          # "WIFI" or "BLE"
    beacon_seen: bool = False            # True if we've seen a beacon from this device (confirmed AP)

    # ── Channel tracking ─────────────────────────────────────────
    channels_seen: Set[int] = field(default_factory=set)
    channel_history: list = field(default_factory=list)
    # channel_history entries: (timestamp, channel_num)
    # Used by rules_engine._eval_rapid_channel_hop

    # ── Frame / traffic stats ────────────────────────────────────
    frame_count: int = 0
    data_bytes: deque = field(default_factory=lambda: deque(maxlen=500))
    burst_frames: deque = field(default_factory=lambda: deque(maxlen=200))

    # ── Burst exfiltration tracking ──────────────────────────────
    burst_bytes: int = 0
    burst_log: deque = field(default_factory=lambda: deque(maxlen=200))
    # burst_log entries: (timestamp, byte_count)
    # Used by rules_engine._eval_burst_exfil

    # ── Anomaly state ────────────────────────────────────────────
    last_anomaly: str = ""             # most recent anomaly tag
    anomaly_score: float = 0.0

    # ── Backward-compat aliases ──────────────────────────────────
    # baseline.py and a few other places used the old short names.
    # These properties let old code keep working without changes.

    @property
    def signals(self) -> deque[int]:
        return self.signal_history

    @property
    def ssids(self) -> set[str]:
        return self.ssids_probed

    @property
    def channels(self) -> set[int]:
        return self.channels_seen

    wds_peers: Set[str] = field(default_factory=set)  # WDS/4-addr frame peers (mesh indicator)

    # ── WiFi 6 fields ────────────────────────────────────────
    twt_info: dict = field(default_factory=dict)
    bss_color: int = 0
    he_fingerprint: dict = field(default_factory=dict)  # Full HE cap extraction (Phase 1A)

    # ── Direction finding (Sprint 3) ─────────────────────────────
    bearing_deg: Optional[float] = None        # 0-360 estimated bearing from sensor
    bearing_confidence: float = 0.0            # 0.0-1.0
    bearing_method: str = ""                   # "omni", "directional", "multi-sample"
    bearing_timestamp: float = 0.0             # when bearing was last updated
    estimated_pos: Optional[tuple] = None      # (lat, lon) estimated position
    position_accuracy_m: float = 0.0           # estimated position error in meters

    # NOTE: AirSnitch SN/RSSI/BSSID/broadcast/mesh tracking is done in
    # centralized state dicts (state.mac_seq_tracker, state.mac_bssid_map,
    # state.broadcast_reflection_tracker, state.mesh_beacons), NOT here.
    # This avoids stale per-device fields and keeps trackers keyed by
    # client MAC (addr2) rather than AP BSSID.

# ═══════════════════════════════════════════════════════════════════
#  BLE Device
# ═══════════════════════════════════════════════════════════════════

@dataclass
class BLEDevice:
    mac: str
    name: str
    rssi: int
    vendor: str
    first_seen: float
    last_seen: float
    adv_type: int = 0
    scan_count: int = 1
    is_rpa: bool = False
    resolved_identity: str = ""       # IRK label if resolved
    identity_address: str = ""        # Static identity address if known
    rpa_resolve_count: int = 0
    services: List[str] = field(default_factory=list)
    mfr_data: dict = field(default_factory=dict)  # Company ID → bytes (from bleak)
    distance_m: float = 0.0            # BLE path-loss estimate
    btrpa_managed: bool = False        # Managed by btrpa-scan bridge
    findmy_detected: bool = False      # Apple Find My / OpenHaystack signature


# ═══════════════════════════════════════════════════════════════════
#  Correlation / Chain Models
# ═══════════════════════════════════════════════════════════════════

@dataclass
class TransmitEvent:
    """
    Single frame transmission event fed to the correlation engine.
    FIX: added signal_dbm — wifi_handler.py passes it in every call.
    """
    timestamp: float
    bssid: str
    frame_size: int
    channel: int
    signal_dbm: int = -100


@dataclass
class P2PSession:
    device_a: str
    device_b: str
    first_seen: float
    last_seen: float
    frame_count: int = 0
    total_bytes: int = 0


@dataclass
class ChainCandidate:
    devices: List[str]
    correlation_score: float
    first_detected: float
    last_detected: float
    event_count: int = 1


# ═══════════════════════════════════════════════════════════════════
#  GPS
# ═══════════════════════════════════════════════════════════════════

@dataclass
class GPSTrackPoint:
    timestamp: float
    lat: float
    lon: float
    alt: float = 0.0
    speed: float = 0.0
    heading: float = 0.0


# ═══════════════════════════════════════════════════════════════════
#  MAC Fingerprinting (randomized MAC clustering)
# ═══════════════════════════════════════════════════════════════════

@dataclass
class MACFingerprint:
    supported_rates: Tuple = ()
    ht_capabilities: Optional[bytes] = None
    vht_capabilities: Optional[bytes] = None
    he_capabilities: Optional[bytes] = None
    vendor_ies: Tuple = ()
    he_mac_cap_hash: str = ""   # SHA256 of HE MAC capability bits (Phase 1A)
    he_phy_cap_hash: str = ""   # SHA256 of HE PHY capability bits (Phase 1A)

    def similarity(self, other: MACFingerprint) -> float:
        """
        Multi-axis fingerprint similarity score (0.0–1.0) for clustering randomized MACs
        to the same physical device despite MAC rotation.

        Scoring approach:
        - Compares 7 capability axes (binary exact-match scoring):
          1. supported_rates (80211b/g rates list)
          2. ht_capabilities (802.11n/HT 26-byte struct)
          3. vht_capabilities (802.11ac/VHT 12-byte struct)
          4. he_capabilities (802.11ax/HE 26-byte struct)
          5. vendor_ies (proprietary information element tuple)
          6. he_mac_cap_hash (SHA256 of HE MAC capability bits)
          7. he_phy_cap_hash (SHA256 of HE PHY capability bits)
        - Each axis contributes +1.0 if both FPs have it AND values match exactly; +0.0 otherwise.
        - Checks = number of axes both FPs can compare (both non-None).
        - Returns score / max(checks, 1) → range [0.0, 1.0].
        - Threshold: >= 0.75 (default _FP_SIMILARITY_THRESHOLD in identity.py) triggers merge.

        Returns: float in [0.0, 1.0]; 1.0 = perfect match on all comparable axes,
        0.0 = no matching axes or insufficient data to compare.
        """
        score = 0.0
        checks = 0
        if self.supported_rates and other.supported_rates:
            checks += 1
            if self.supported_rates == other.supported_rates:
                score += 1.0
        if self.ht_capabilities is not None and other.ht_capabilities is not None:
            checks += 1
            if self.ht_capabilities == other.ht_capabilities:
                score += 1.0
        if self.vht_capabilities is not None and other.vht_capabilities is not None:
            checks += 1
            if self.vht_capabilities == other.vht_capabilities:
                score += 1.0
        if self.he_capabilities is not None and other.he_capabilities is not None:
            checks += 1
            if self.he_capabilities == other.he_capabilities:
                score += 1.0
        if self.vendor_ies and other.vendor_ies:
            checks += 1
            if self.vendor_ies == other.vendor_ies:
                score += 1.0
        # HE capability hashes provide high-confidence fingerprint matching
        if self.he_mac_cap_hash and other.he_mac_cap_hash:
            checks += 1
            if self.he_mac_cap_hash == other.he_mac_cap_hash:
                score += 1.0
        if self.he_phy_cap_hash and other.he_phy_cap_hash:
            checks += 1
            if self.he_phy_cap_hash == other.he_phy_cap_hash:
                score += 1.0
        return score / max(checks, 1)

    @property
    def composite_hash(self) -> str:
        """
        Deterministic hash of all fingerprint axes for O(1) exact-match lookup.
        Two fingerprints with the same composite_hash have similarity == 1.0.
        """
        parts = [
            str(self.supported_rates),
            self.ht_capabilities.hex() if self.ht_capabilities else "",
            self.vht_capabilities.hex() if self.vht_capabilities else "",
            self.he_capabilities.hex() if self.he_capabilities else "",
            str(self.vendor_ies),
            self.he_mac_cap_hash,
            self.he_phy_cap_hash,
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


# ═══════════════════════════════════════════════════════════════════
#  Mission / Baseline Profiles
# ═══════════════════════════════════════════════════════════════════

@dataclass
class MissionProfile:
    name: str
    description: str = ""
    created_at: float = 0.0
    channels_2g: List[int] = field(default_factory=lambda: [1, 6, 11])
    channels_5g: List[int] = field(default_factory=list)
    channels_6g: List[int] = field(default_factory=list)
    enable_6g: bool = True
    ble_enabled: bool = True
    deauth_threshold: int = 50
    burst_threshold: int = 55
    jitter_threshold: float = 12.0
    authorized_devices: List[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class BaselineDevice:
    bssid: str
    ssid: str
    vendor: str
    security: str
    he_capable: bool
    mfp_capable: bool
    channels: List[int] = field(default_factory=list)
    avg_signal: float = -100.0
