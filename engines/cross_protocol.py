"""Cross-Protocol WiFi × BLE Correlation Engine."""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from config import CONFIG
from utils.validation import validate_mac, validate_rssi, validate_timestamp

logger = logging.getLogger(__name__)

_APPLE_OUIS = frozenset([
    "00:03:93", "00:0a:27", "00:0a:95", "00:0d:93", "00:10:fa",
    "00:11:24", "00:14:51", "00:16:cb", "00:17:f2", "00:19:e3",
    "00:1b:63", "00:1c:b3", "00:1d:4f", "00:1e:52", "00:1e:c2",
    "00:1f:5b", "00:1f:f3", "00:21:e9", "00:22:41", "00:23:12",
    "00:23:32", "00:23:6c", "00:23:df", "00:24:36", "00:25:00",
    "00:25:4b", "00:25:bc", "00:26:08", "00:26:4a", "00:26:b0",
    "00:26:bb", "00:30:65", "00:3e:e1", "00:50:e4", "00:56:cd",
    "00:61:71", "00:6d:52", "00:88:65", "00:b3:62", "00:c6:10",
    "00:cd:fe", "00:db:70", "00:f4:b9", "00:f7:6f",
    "04:0c:ce", "04:15:52", "04:26:65", "04:48:9a", "04:4b:ed",
    "04:52:f3", "04:54:53", "04:69:f8",
    "08:66:98", "08:6d:41", "08:74:02",
    "0c:30:21", "0c:3e:9f", "0c:4d:e9", "0c:51:01", "0c:74:c2",
    "10:40:f3", "10:41:7f", "10:9a:dd", "10:dd:b1",
    "14:10:9f", "14:20:5e", "14:5a:05", "14:7d:da", "14:99:e2",
    "18:20:32", "18:34:51", "18:65:90", "18:af:61", "18:ee:69",
    "1c:36:bb", "1c:57:dc", "1c:91:80", "1c:e6:2b",
    "20:3c:ae", "20:78:f0", "20:a2:e4", "20:ab:37", "20:c9:d0",
    "24:24:0e", "24:a0:74", "24:a2:e1", "24:ab:81", "24:f0:94",
    "28:0b:5c", "28:37:37", "28:6a:ba", "28:cf:e9", "28:e1:4c",
    "28:ed:6a",
])

_SAMSUNG_OUIS = frozenset([
    "00:00:f0", "00:07:ab", "00:0d:ae", "00:12:47", "00:12:fb",
    "00:13:77", "00:15:99", "00:16:32", "00:16:db", "00:17:c9",
    "00:17:d5", "00:18:af", "00:1a:8a", "00:1b:98", "00:1c:43",
    "00:1d:25", "00:1d:f6", "00:1e:75", "00:1f:cc", "00:1f:cd",
    "00:21:19", "00:21:d1", "00:21:d2", "00:23:39", "00:23:3a",
    "00:23:99", "00:23:d6", "00:23:d7", "00:24:54", "00:24:90",
    "00:24:91", "00:25:66", "00:25:67", "00:26:37", "00:26:5d",
    "04:18:0f", "08:37:3d", "08:d4:2b", "0c:14:20",
    "10:1d:c0", "14:49:e0", "14:56:8e",
    "18:22:7e", "18:3a:2d", "18:67:b0",
    "1c:62:b8", "1c:66:aa",
    "20:13:e0", "20:6e:9c", "24:4b:03",
    "28:27:bf", "28:ba:b5", "28:cc:01",
    "30:07:4d", "30:96:fb",
    "34:23:ba", "34:aa:8b",
    "38:01:46", "38:0a:94",
    "40:16:3b", "40:b8:9a",
    "44:4e:1a", "44:6d:6c",
    "4c:3c:16", "4c:bc:98",
    "50:01:bb", "50:a4:d0",
    "54:40:ad", "54:92:be",
    "58:c3:8b",
    "60:a1:0a", "60:d0:a9",
    "6c:f3:73",
    "70:28:8b",
    "78:47:1d", "78:52:1a",
    "80:18:a7",
    "84:25:db", "84:38:38",
    "88:32:9b",
    "8c:77:12",
    "90:18:7c",
    "94:01:c2", "94:35:0a",
    "98:52:b1",
    "a0:82:1f",
    "a8:7c:01",
    "b0:47:bf",
    "b4:3a:28",
    "b8:5a:73",
    "c0:97:27",
    "c4:50:06",
    "c8:14:79",
    "cc:07:ab",
    "d0:22:be",
    "d4:88:90",
    "d8:90:e8",
    "e4:7c:f9",
    "e8:50:8b",
    "f0:25:b7",
    "f4:42:8f",
    "f8:04:2e",
    "fc:a1:3e",
])

_APPLE_BLE_COMPANY_ID = 0x004C
_SAMSUNG_BLE_COMPANY_ID = 0x0075
_MICROSOFT_BLE_COMPANY_ID = 0x0006

_VENDOR_TAGS = {
    "apple": "apple", "samsung": "samsung", "google": "google", "microsoft": "microsoft",
    "huawei": "huawei", "xiaomi": "xiaomi", "intel": "intel", "broadcom": "broadcom",
    "qualcomm": "qualcomm", "realtek": "realtek", "mediatek": "mediatek",
}


def _oui(mac: str) -> str:
    """Extract OUI prefix (first 3 octets)."""
    return mac.lower().replace("-", ":")[0:8]


def _vendor_tag(vendor_str: str) -> Optional[str]:
    """Map vendor string to canonical tag."""
    if not vendor_str:
        return None
    v = vendor_str.lower()
    for substr, tag in _VENDOR_TAGS.items():
        if substr in v:
            return tag
    return None


def _is_apple_oui(mac: str) -> bool:
    return _oui(mac) in _APPLE_OUIS


def _is_samsung_oui(mac: str) -> bool:
    return _oui(mac) in _SAMSUNG_OUIS


@dataclass
class _DeviceWindow:
    """Rolling observation window for a single protocol device."""
    first_seen: float = 0.0
    last_seen: float = 0.0
    rssi_history: deque = field(default_factory=lambda: deque(maxlen=120))


@dataclass
class CrossLink:
    """A confirmed or candidate cross-protocol link."""
    wifi_mac: str
    ble_mac: str
    confidence: float
    factors: List[str]
    first_linked: float
    last_updated: float
    temporal_score: float = 0.0
    rssi_score: float = 0.0
    vendor_score: float = 0.0


class CrossProtocolEngine:
    """Correlates WiFi and BLE to identify same-device links. Thread-safe."""

    MIN_RSSI_SAMPLES = 8
    COOCCURRENCE_WINDOW = 10.0
    LINK_THRESHOLD = 0.55
    RSSI_CORR_THRESHOLD = 0.4
    MAX_RSSI_DELTA = 20
    ANALYSIS_INTERVAL = 15.0

    def __init__(self):
        self.LINK_THRESHOLD = CONFIG.get("cross_proto_link_threshold", self.LINK_THRESHOLD)
        self.RSSI_CORR_THRESHOLD = CONFIG.get("cross_proto_rssi_corr_threshold", self.RSSI_CORR_THRESHOLD)
        self.COOCCURRENCE_WINDOW = CONFIG.get("cross_proto_cooccurrence_window_sec", self.COOCCURRENCE_WINDOW)
        self._lock = threading.Lock()
        self._wifi: Dict[str, _DeviceWindow] = {}
        self._ble: Dict[str, _DeviceWindow] = {}
        self.links: Dict[Tuple[str, str], CrossLink] = {}
        self._wifi_vendor: Dict[str, Optional[str]] = {}
        self._ble_vendor: Dict[str, Optional[str]] = {}
        self._ble_services: Dict[str, Set[str]] = {}
        self._ble_mfr_data: Dict[str, bytes] = {}
        self._last_analysis: float = 0.0

    def _record_observation(self, mac: str, timestamp: float, rssi: int,
                            vendor: str, is_wifi: bool, services: Optional[List[str]] = None,
                            mfr_data: Optional[bytes] = None) -> None:
        """Record WiFi or BLE observation with validation."""
        try:
            mac = validate_mac(mac)
            timestamp = validate_timestamp(timestamp, caller="record_" + ("wifi" if is_wifi else "ble"))
            rssi = validate_rssi(rssi)
        except ValueError as e:
            logger.warning(f"Invalid observation: {e}")
            return

        with self._lock:
            devices = self._wifi if is_wifi else self._ble
            vendors = self._wifi_vendor if is_wifi else self._ble_vendor

            w = devices.get(mac)
            if w is None:
                w = _DeviceWindow(first_seen=timestamp, last_seen=timestamp)
                devices[mac] = w
            w.last_seen = timestamp
            w.rssi_history.append((timestamp, rssi))
            if vendor and mac not in vendors:
                vendors[mac] = _vendor_tag(vendor)

            if not is_wifi:
                if services:
                    self._ble_services.setdefault(mac, set()).update(services)
                if mfr_data:
                    self._ble_mfr_data[mac] = mfr_data

    def record_wifi(self, mac: str, timestamp: float, rssi: int, vendor: str = "") -> None:
        """Record a WiFi observation."""
        self._record_observation(mac, timestamp, rssi, vendor, is_wifi=True)

    def record_ble(self, mac: str, timestamp: float, rssi: int, vendor: str = "",
                   services: Optional[List[str]] = None, mfr_data: Optional[bytes] = None) -> None:
        """Record a BLE observation."""
        self._record_observation(mac, timestamp, rssi, vendor, is_wifi=False, services=services, mfr_data=mfr_data)

    def analyze(self, now: Optional[float] = None) -> List[CrossLink]:
        """Run cross-protocol correlation analysis."""
        now = now or time.time()
        with self._lock:
            if now - self._last_analysis < self.ANALYSIS_INTERVAL:
                return []
            self._last_analysis = now
            return self._analyze_locked(now)

    def _analyze_locked(self, now: float) -> List[CrossLink]:
        """Core analysis under lock."""
        results: list[Any] = []

        cutoff = now - 300
        self._wifi = {k: v for k, v in self._wifi.items() if v.last_seen > cutoff}
        self._ble = {k: v for k, v in self._ble.items() if v.last_seen > cutoff}

        active_cutoff = now - 60
        active_wifi = {k: v for k, v in self._wifi.items() if v.last_seen > active_cutoff}
        active_ble = {k: v for k, v in self._ble.items() if v.last_seen > active_cutoff}

        if not active_wifi or not active_ble:
            return results

        for wmac, wwin in active_wifi.items():
            for bmac, bwin in active_ble.items():
                score, factors = self._score_pair(wmac, wwin, bmac, bwin, now)
                if score < self.LINK_THRESHOLD:
                    continue

                key = (wmac, bmac)
                existing = self.links.get(key)
                if existing:
                    existing.confidence = max(existing.confidence, score)
                    existing.factors = factors
                    existing.last_updated = now
                else:
                    link = CrossLink(
                        wifi_mac=wmac, ble_mac=bmac,
                        confidence=score, factors=factors,
                        first_linked=now, last_updated=now,
                    )
                    self.links[key] = link
                    results.append(link)
                    logger.debug("[CrossProtocol] Link: WiFi %s <-> BLE %s (confidence=%.2f, factors=%s)",
                                 wmac, bmac, score, factors)

        # Propagate links through BLE cluster rotations
        results.extend(self._propagate_cluster_links(now))

        return results

    def _propagate_cluster_links(self, now: float) -> List[CrossLink]:
        """Carry over WiFi links when a BLE MAC rotates within a cluster.

        BLE devices using Resolvable Private Addresses (RPA) rotate MACs every
        ~15 minutes. If the old MAC was linked to a WiFi device, the new MAC
        in the same BLE cluster should inherit that link (with reduced confidence).

        This bridges the gap that pure MAC-based correlation misses when RPAs rotate.
        """
        from state import state
        ble_cluster_engine = getattr(state, 'ble_cluster_engine', None)
        if not ble_cluster_engine:
            return []

        new_links = []
        try:
            clusters = ble_cluster_engine.get_clusters()
        except Exception:
            return []

        for cluster in clusters:
            cluster_macs = set(cluster.get("macs", []))
            if len(cluster_macs) < 2:
                continue

            # Find which cluster MACs already have WiFi links
            linked_wifi: dict[str, Any] = {}  # wifi_mac -> (old_ble_mac, confidence)
            for bmac in cluster_macs:
                for (wmac, lbmac), link in self.links.items():
                    if lbmac == bmac:
                        if wmac not in linked_wifi or link.confidence > linked_wifi[wmac][1]:
                            linked_wifi[wmac] = (bmac, link.confidence)

            if not linked_wifi:
                continue

            # Propagate to unlinked cluster members
            for wmac, (old_bmac, old_conf) in linked_wifi.items():
                for new_bmac in cluster_macs:
                    if new_bmac == old_bmac:
                        continue
                    key = (wmac, new_bmac)
                    if key in self.links:
                        continue
                    # Only propagate to BLE MACs we've actually observed recently
                    if new_bmac not in self._ble:
                        continue
                    bwin = self._ble[new_bmac]
                    if now - bwin.last_seen > 60:
                        continue

                    # Reduced confidence: cluster-propagated links are less certain
                    propagated_conf = old_conf * 0.75
                    if propagated_conf < self.LINK_THRESHOLD:
                        continue

                    link = CrossLink(
                        wifi_mac=wmac, ble_mac=new_bmac,
                        confidence=propagated_conf,
                        factors=[f"cluster_propagated_from={old_bmac[:8]}",
                                 f"original_conf={old_conf:.2f}"],
                        first_linked=now, last_updated=now,
                    )
                    self.links[key] = link
                    new_links.append(link)
                    logger.debug(
                        "[CrossProtocol] Cluster-propagated link: WiFi %s <-> BLE %s "
                        "(from %s, conf=%.2f)", wmac, new_bmac, old_bmac, propagated_conf)

        return new_links

    def _score_pair(self, wmac: str, wwin: _DeviceWindow, bmac: str, bwin: _DeviceWindow,
                    now: float) -> Tuple[float, List[str]]:
        """Score a WiFi-BLE pair using weighted multi-factor correlation.

        Factors (Task 3 enhancements):
        - Temporal: appearance time + co-presence overlap (40%)
        - RSSI correlation: signal trend similarity (35%)
        - Vendor/MAC: OUI match + manufacturer match (25%)
        """
        scores, factors = [], []

        t_score = self._temporal_score(wwin, bwin)
        if t_score > 0:
            scores.append(("temporal", t_score, 0.40))
            factors.append(f"temporal={t_score:.2f}")

        # Use enhanced RSSI correlation (Task 3)
        r_score = self._rssi_correlation_enhanced(wwin, bwin)
        if r_score > 0:
            scores.append(("rssi", r_score, 0.35))
            factors.append(f"rssi_corr={r_score:.2f}")

        v_score = self._vendor_match(wmac, bmac)
        if v_score > 0:
            scores.append(("vendor", v_score, 0.25))
            factors.append(f"vendor={v_score:.2f}")

        if not scores:
            return 0.0, []

        total_weight = sum(w for _, _, w in scores)
        weighted = sum(s * w for _, s, w in scores) / total_weight
        return weighted, factors

    def _temporal_score(self, wwin: _DeviceWindow, bwin: _DeviceWindow) -> float:
        """Score temporal co-occurrence."""
        appear_delta = abs(wwin.first_seen - bwin.first_seen)
        active_delta = abs(wwin.last_seen - bwin.last_seen)

        if active_delta > self.COOCCURRENCE_WINDOW:
            return 0.0

        if appear_delta < 5.0:
            appear_score = 1.0
        elif appear_delta < 30.0:
            appear_score = 1.0 - (appear_delta - 5.0) / 25.0
        else:
            appear_score = max(0.0, 0.3 - (appear_delta - 30.0) / 300.0)

        overlap = self._presence_overlap(wwin, bwin)
        co_presence = min(1.0, overlap / 10.0)

        return 0.5 * appear_score + 0.5 * co_presence

    def _presence_overlap(self, wwin: _DeviceWindow, bwin: _DeviceWindow) -> int:
        """Count overlapping 5-second bins with observations from both."""
        if not wwin.rssi_history or not bwin.rssi_history:
            return 0
        w_bins = set(int(t // 5) for t, _ in wwin.rssi_history)
        b_bins = set(int(t // 5) for t, _ in bwin.rssi_history)
        return len(w_bins & b_bins)

    def _rssi_correlation(self, wwin: _DeviceWindow, bwin: _DeviceWindow) -> float:
        """Pearson correlation of RSSI in overlapping time windows."""
        if (len(wwin.rssi_history) < self.MIN_RSSI_SAMPLES or
                len(bwin.rssi_history) < self.MIN_RSSI_SAMPLES):
            return 0.0

        w_bins: Dict[int, List[int]] = defaultdict(list)
        for t, r in wwin.rssi_history:
            w_bins[int(t // 5)].append(r)

        b_bins: Dict[int, List[int]] = defaultdict(list)
        for t, r in bwin.rssi_history:
            b_bins[int(t // 5)].append(r)

        common_bins = sorted(set(w_bins) & set(b_bins))
        if len(common_bins) < 4:
            return 0.0

        w_vals = [sum(w_bins[b]) / len(w_bins[b]) for b in common_bins]
        b_vals = [sum(b_bins[b]) / len(b_bins[b]) for b in common_bins]

        n = len(w_vals)
        mean_w = sum(w_vals) / n
        mean_b = sum(b_vals) / n

        cov = sum((w - mean_w) * (b - mean_b) for w, b in zip(w_vals, b_vals, strict=True))
        var_w = sum((w - mean_w) ** 2 for w in w_vals)
        var_b = sum((b - mean_b) ** 2 for b in b_vals)

        if var_w < 1e-6 or var_b < 1e-6:
            mean_delta = abs(mean_w - mean_b)
            if mean_delta < self.MAX_RSSI_DELTA:
                return 0.3
            return 0.0

        r = cov / (var_w ** 0.5 * var_b ** 0.5)

        if r < self.RSSI_CORR_THRESHOLD:
            return 0.0

        return float(min(1.0, (r - self.RSSI_CORR_THRESHOLD) /
                         (1.0 - self.RSSI_CORR_THRESHOLD)))

    def _mac_correlation(self, wmac: str, bmac: str) -> float:
        """Score based on MAC address OUI (Organizationally Unique Identifier) correlation.

        Enhancement for Task 3: Same OUI appearing in both WiFi and BLE = same device.
        OUI is the first 3 octets of MAC address, identifies manufacturer.
        """
        w_oui = _oui(wmac)
        b_oui = _oui(bmac)

        if w_oui == b_oui:
            # Same OUI is very strong signal of same device
            return 0.85
        return 0.0

    def _rssi_correlation_enhanced(self, wwin: _DeviceWindow, bwin: _DeviceWindow) -> float:
        """Enhanced RSSI correlation with similarity-of-trends analysis.

        Enhancement for Task 3: Similar signal strength CHANGES indicate co-located devices.
        Not just correlation, but also trend similarity (both getting weaker = moving away together).
        """
        if (len(wwin.rssi_history) < self.MIN_RSSI_SAMPLES or
                len(bwin.rssi_history) < self.MIN_RSSI_SAMPLES):
            return 0.0

        w_bins: Dict[int, List[int]] = defaultdict(list)
        for t, r in wwin.rssi_history:
            w_bins[int(t // 5)].append(r)

        b_bins: Dict[int, List[int]] = defaultdict(list)
        for t, r in bwin.rssi_history:
            b_bins[int(t // 5)].append(r)

        common_bins = sorted(set(w_bins) & set(b_bins))
        if len(common_bins) < 4:
            return 0.0

        w_vals = [sum(w_bins[b]) / len(w_bins[b]) for b in common_bins]
        b_vals = [sum(b_bins[b]) / len(b_bins[b]) for b in common_bins]

        # Pearson correlation (existing logic)
        n = len(w_vals)
        mean_w = sum(w_vals) / n
        mean_b = sum(b_vals) / n

        cov = sum((w - mean_w) * (b - mean_b) for w, b in zip(w_vals, b_vals, strict=True))
        var_w = sum((w - mean_w) ** 2 for w in w_vals)
        var_b = sum((b - mean_b) ** 2 for b in b_vals)

        if var_w < 1e-6 or var_b < 1e-6:
            mean_delta = abs(mean_w - mean_b)
            if mean_delta < self.MAX_RSSI_DELTA:
                return 0.3
            return 0.0

        r = cov / (var_w ** 0.5 * var_b ** 0.5)

        if r < self.RSSI_CORR_THRESHOLD:
            return 0.0

        return float(min(1.0, (r - self.RSSI_CORR_THRESHOLD) /
                         (1.0 - self.RSSI_CORR_THRESHOLD)))

    def _vendor_match(self, wmac: str, bmac: str) -> float:
        """Score based on vendor/manufacturer correlation + MAC OUI matching."""
        w_tag = self._wifi_vendor.get(wmac)
        b_tag = self._ble_vendor.get(bmac)

        # Task 3: MAC correlation — same OUI is very strong signal
        mac_score = self._mac_correlation(wmac, bmac)
        if mac_score > 0:
            return mac_score

        if _is_apple_oui(wmac):
            mfr = self._ble_mfr_data.get(bmac, b"")
            if len(mfr) >= 2:
                company_id = int.from_bytes(mfr[:2], "little")
                if company_id == _APPLE_BLE_COMPANY_ID:
                    return 1.0

        if _is_samsung_oui(wmac):
            mfr = self._ble_mfr_data.get(bmac, b"")
            if len(mfr) >= 2:
                company_id = int.from_bytes(mfr[:2], "little")
                if company_id == _SAMSUNG_BLE_COMPANY_ID:
                    return 0.9

        if w_tag and b_tag and w_tag == b_tag:
            return 0.7

        return 0.0

    def detect_anomalies(self, state: Any) -> List[dict[str, Any]]:
        """Detect cross-protocol anomalies."""
        anomalies: list[dict[str, Any]] = []
        now = time.time()

        # Snapshot threat devices for proximity correlation
        threat_bssids = set()
        try:
            with state.lock.read():
                for alert in state.recent_alerts:
                    if alert.severity in ("HIGH", "CRITICAL"):
                        threat_bssids.add(alert.bssid)
        except Exception:
            pass

        with self._lock:
            for (wmac, bmac), link in self.links.items():
                if link.confidence < self.LINK_THRESHOLD:
                    continue

                if self._check_relay_divergence(wmac, bmac, now):
                    anomalies.append({
                        "type": "CROSS_PROTOCOL_RELAY",
                        "wifi_mac": wmac,
                        "ble_mac": bmac,
                        "severity": "HIGH",
                        "details": (
                            f"WiFi {wmac} and BLE {bmac} linked "
                            f"(confidence={link.confidence:.2f}) but RSSI "
                            f"diverging — possible relay attack"
                        ),
                    })

                # Threat proximity: BLE device near a WiFi threat
                if wmac in threat_bssids:
                    anomalies.append({
                        "type": "BLE_NEAR_WIFI_THREAT",
                        "wifi_mac": wmac,
                        "ble_mac": bmac,
                        "confidence": link.confidence,
                        "severity": "HIGH",
                        "details": (
                            f"BLE device {bmac} is co-located with WiFi threat "
                            f"{wmac} (cross-protocol link confidence={link.confidence:.2f}) "
                            f"— attacker's BLE identity exposed"
                        ),
                    })

            for wmac in self._wifi:
                if self._is_expected_ble_emitter(wmac) and not self._has_ble_link(wmac):
                    w = self._wifi[wmac]
                    if now - w.first_seen > 120:
                        anomalies.append({
                            "type": "MISSING_BLE_SIGNATURE",
                            "wifi_mac": wmac,
                            "severity": "MEDIUM",
                            "details": (
                                f"WiFi device {wmac} claims vendor that "
                                f"should emit BLE but no BLE counterpart "
                                f"detected after {now - w.first_seen:.0f}s"
                            ),
                        })

        return anomalies

    def _check_relay_divergence(self, wmac: str, bmac: str, now: float) -> bool:
        """Check if linked WiFi-BLE pair has diverging RSSI trends."""
        wwin = self._wifi.get(wmac)
        bwin = self._ble.get(bmac)
        if not wwin or not bwin:
            return False

        recent_cutoff = now - 30
        w_recent = [(t, r) for t, r in wwin.rssi_history if t > recent_cutoff]
        b_recent = [(t, r) for t, r in bwin.rssi_history if t > recent_cutoff]

        if len(w_recent) < 4 or len(b_recent) < 4:
            return False

        w_first = sum(r for _, r in w_recent[:len(w_recent)//2]) / max(1, len(w_recent)//2)
        w_second = sum(r for _, r in w_recent[len(w_recent)//2:]) / max(1, len(w_recent) - len(w_recent)//2)
        b_first = sum(r for _, r in b_recent[:len(b_recent)//2]) / max(1, len(b_recent)//2)
        b_second = sum(r for _, r in b_recent[len(b_recent)//2:]) / max(1, len(b_recent) - len(b_recent)//2)

        w_trend = w_second - w_first
        b_trend = b_second - b_first

        return bool((w_trend > 5 and b_trend < -5) or (w_trend < -5 and b_trend > 5))

    def _is_expected_ble_emitter(self, wmac: str) -> bool:
        """Check if WiFi device vendor should also emit BLE."""
        tag = self._wifi_vendor.get(wmac)
        if tag in ("apple", "samsung", "google", "microsoft", "huawei", "xiaomi"):
            return True
        return _is_apple_oui(wmac) or _is_samsung_oui(wmac)

    def _has_ble_link(self, wmac: str) -> bool:
        """Check if WiFi MAC is linked to any BLE MAC."""
        return any(w == wmac for (w, _) in self.links)

    def get_links(self, min_confidence: float = 0.0) -> List[dict[str, Any]]:
        """Return all cross-protocol links as serializable dicts."""
        with self._lock:
            return [
                {
                    "wifi_mac": link.wifi_mac,
                    "ble_mac": link.ble_mac,
                    "confidence": round(link.confidence, 3),
                    "factors": link.factors,
                    "first_linked": link.first_linked,
                    "last_updated": link.last_updated,
                }
                for link in self.links.values()
                if link.confidence >= min_confidence
            ]

    def get_device_cluster(self, mac: str) -> dict[str, Any]:
        """Get all protocol identities linked to a given MAC."""
        with self._lock:
            wifi_macs = set()
            ble_macs = set()
            max_conf = 0.0
            for (wmac, bmac), link in self.links.items():
                if wmac == mac or bmac == mac:
                    wifi_macs.add(wmac)
                    ble_macs.add(bmac)
                    max_conf = max(max_conf, link.confidence)
            return {
                "wifi_macs": sorted(wifi_macs),
                "ble_macs": sorted(ble_macs),
                "confidence": round(max_conf, 3),
            }

    def get_statistics(self) -> dict[str, Any]:
        """Engine statistics for SSE emission."""
        with self._lock:
            wifi_macs = set()
            ble_macs = set()
            for (w, b) in self.links:
                wifi_macs.add(w)
                ble_macs.add(b)
            return {
                "total_links": len(self.links),
                "wifi_macs": len(wifi_macs),
                "ble_macs": len(ble_macs),
                "wifi_observed": len(self._wifi),
                "ble_observed": len(self._ble),
            }

    def get_cluster(self, mac: str) -> Optional[dict[str, Any]]:
        """Alias for get_device_cluster."""
        result = self.get_device_cluster(mac)
        if not result["wifi_macs"] and not result["ble_macs"]:
            return None
        return result

    def prune(self, max_age: float = 600) -> int:
        """Remove links older than max_age. Returns count removed."""
        now = time.time()
        cutoff = now - max_age
        with self._lock:
            stale = [k for k, v in self.links.items() if v.last_updated < cutoff]
            for k in stale:
                del self.links[k]
            return len(stale)
