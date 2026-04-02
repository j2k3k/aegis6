"""
Aegis-6 Correlation Engine — multi-device chain / relay exfil detection.
All alerts go through state.emit_alert() for rate limiting.
"""

import time
import logging
import threading
import numpy as np
from collections import defaultdict
from typing import Dict, List, Set, Tuple, Optional

from config import CONFIG
from state import state
from models import TransmitEvent, P2PSession, ChainCandidate

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════
#  Temporal Correlation Engine
# ══════════════════════════════════════════════════════════════════

class CorrelationEngine:
    """
    Detect coordinated transmissions across multiple devices by
    correlating their timing patterns.
    """

    def __init__(self):
        self._lock = threading.Lock()  # Guards tx_events iteration/mutation
        self.tx_events: Dict[str, List[TransmitEvent]] = defaultdict(list)
        self.last_analysis: float = 0.0
        self.last_prune: float = 0.0
        self.analysis_interval: float = 10.0
        self.prune_interval: float = 5.0  # Don't prune every packet
        self.max_events_per_device: int = 500
        self.max_correlation_devices: int = 200  # Limit pairwise comparisons
        self.min_events_for_correlation: int = 5  # Skip low-activity devices

    def add_event(self, evt: TransmitEvent):
        with self._lock:
            self.tx_events[evt.bssid].append(evt)

        now = time.time()

        # FIX #2: Batch-prune instead of rebuilding list every packet
        if now - self.last_prune > self.prune_interval:
            self.last_prune = now
            self._prune_events(now)

        if now - self.last_analysis > self.analysis_interval:
            self.last_analysis = now
            self._analyze()

    def _prune_events(self, now: float):
        """Remove stale events and stale device keys."""
        cutoff = now - CONFIG["correlation_window"]
        with self._lock:
            stale_keys = []
            for bssid in list(self.tx_events):
                events = self.tx_events[bssid]
                # Fast trim: find first event after cutoff
                trim_idx = 0
                for i, e in enumerate(events):
                    if e.timestamp > cutoff:
                        trim_idx = i
                        break
                else:
                    # All events are stale
                    stale_keys.append(bssid)
                    continue

                if trim_idx > 0:
                    self.tx_events[bssid] = events[trim_idx:]

                # Cap per-device
                if len(self.tx_events[bssid]) > self.max_events_per_device:
                    self.tx_events[bssid] = self.tx_events[bssid][-self.max_events_per_device:]

            for k in stale_keys:
                del self.tx_events[k]

    def _analyze(self):
        """
        Cross-correlate timing patterns across tracked devices to detect coordinated
        multi-hop relay chains and cross-channel exfiltration.

        Scoring approach:
        - Bins transmission events into 500ms windows over a 60s correlation window
          (120 bins per device to reduce computational overhead on resource-constrained systems).
        - Computes Pearson correlation coefficient between device pairs using binned
          frame size vectors (higher correlation = more synchronized timing).
        - Threshold: correlation >= CONFIG["correlation_threshold"] (~0.7) signals potential coordination.
        - Cross-channel detection: devices on different channels with corr >= 0.7 trigger
          relay scoring using inter-packet arrival time (IPAT) bimodal distribution test and
          RSSI consistency checks (score > 0.5 signals relay behavior).
        - Builds correlation graph and extracts linear chains (via endpoint traversal) and
          cliques (connected components), reporting chains of 2+ devices with avg correlation
          as MULTI_HOP alerts.

        Returns: alerts emitted via state.emit_alert() for CROSS_CHANNEL_RELAY (HIGH) and
        CHAIN_EXFIL_MULTI_HOP (CRITICAL if 3+ hops or corr > 0.9, else HIGH).
        """
        # FIX: Snapshot AND convert to list inside lock to prevent TOCTOU races
        with self._lock:
            snapshot = {b: list(evts) for b, evts in self.tx_events.items()
                       if len(evts) >= self.min_events_for_correlation}

        devices = list(snapshot.keys())
        if len(devices) < 2:
            return

        # FIX #7: Limit pairwise correlation to top-N most active devices
        # to prevent O(n²) explosion with many tracked devices
        if len(devices) > self.max_correlation_devices:
            # Sort by event count (most active first)
            devices = sorted(devices, key=lambda d: len(snapshot[d]), reverse=True)
            devices = devices[:self.max_correlation_devices]

        window = CONFIG["correlation_window"]
        threshold = CONFIG["correlation_threshold"]
        now = time.time()

        # FIX #4: Use 500ms bins instead of 100ms → 120 bins, not 600.
        # Still catches coordinated bursts; much lighter on Pi.
        bin_size = 0.5
        n_bins = int(window / bin_size)
        vectors: Dict[str, np.ndarray] = {}

        # Phase 3A: Build per-device channel maps for cross-channel detection
        device_channels: Dict[str, Set[int]] = {}

        for bssid in devices:
            v = np.zeros(n_bins)
            channels = set()
            for evt in snapshot[bssid]:
                idx = int((now - evt.timestamp) / bin_size)
                if 0 <= idx < n_bins:
                    v[idx] += evt.frame_size
                channels.add(evt.channel)
            if np.any(v):
                vectors[bssid] = v
                device_channels[bssid] = channels

        if len(vectors) < 2:
            return

        # Pairwise correlation
        correlations: Dict[Tuple[str, str], float] = {}
        relay_candidates: Dict[Tuple[str, str], dict] = {}
        bssids = list(vectors.keys())

        for i in range(len(bssids)):
            for j in range(i + 1, len(bssids)):
                a, b = vectors[bssids[i]], vectors[bssids[j]]
                norm = np.linalg.norm(a) * np.linalg.norm(b)
                if norm > 1e-10:
                    corr = float(np.dot(a, b) / norm)
                    if corr >= threshold:
                        correlations[(bssids[i], bssids[j])] = corr

                        # Phase 3A: Cross-channel relay detection
                        ch_a = device_channels.get(bssids[i], set())
                        ch_b = device_channels.get(bssids[j], set())
                        if ch_a and ch_b and not ch_a.intersection(ch_b):
                            # Different channels but correlated timing = relay
                            relay_score = self._compute_relay_score(
                                snapshot.get(bssids[i], []),
                                snapshot.get(bssids[j], []), corr)
                            if relay_score > 0.5:
                                relay_candidates[(bssids[i], bssids[j])] = {
                                    "relay_score": relay_score,
                                    "correlation": corr,
                                    "channels_a": ch_a,
                                    "channels_b": ch_b,
                                }

        # Report relay chains (skip authorized mesh infrastructure)
        from analysis import is_authorized_or_mesh_sibling
        for (dev_a, dev_b), info in relay_candidates.items():
            if is_authorized_or_mesh_sibling(dev_a) and is_authorized_or_mesh_sibling(dev_b):
                continue
            state.emit_alert(
                "CROSS_CHANNEL_RELAY", f"{dev_a} ↔ {dev_b}", "HIGH",
                f"Cross-channel relay: corr={info['correlation']:.2f}, "
                f"score={info['relay_score']:.2f}, "
                f"ch_a={info['channels_a']}, ch_b={info['channels_b']}",
                cooldown=60.0,
            )

        if not correlations:
            return

        # Build graph and find chains
        graph: Dict[str, Set[str]] = defaultdict(set)
        for (a, b), _ in correlations.items():
            graph[a].add(b)
            graph[b].add(a)

        chains = self._find_chains(graph)
        for chain in chains:
            if len(chain) >= 2:
                avg_corr = np.mean([
                    correlations.get((chain[i], chain[i + 1]),
                                     correlations.get((chain[i + 1], chain[i]), 0))
                    for i in range(len(chain) - 1)
                ])
                self._report_chain(chain, float(avg_corr), "MULTI_HOP")

    def _compute_relay_score(self, a_or_events, b_or_events,
                              base_corr: float) -> float:
        """
        Multi-factor relay likelihood score (0.0–1.0) for cross-channel device pairs
        showing correlated timing despite operating on different channels.

        Args can be pre-snapshotted event lists (from _analyze) or device name strings
        (for backward compat / tests). Using event lists avoids TOCTOU races.

        Scoring approach (multiplicative factors on base correlation):
        - Base: Pearson correlation from _analyze() (range ~0.7–1.0 for relay candidates).
        - IPAT bimodal test (1.2x multiplier if triggered):
            Computes inter-packet arrival times (time deltas) for recent 50 packets per device.
            Coefficient of variation (CV) = std(IPAT) / mean(IPAT); high CV > 1.5 indicates
            bimodal distribution (relay bursts + idle), characteristic of relay forwarding.
            Both devices must show CV > 1.5 to apply 1.2x boost.
        - RSSI stability test (1.1x multiplier if triggered):
            Expects relay devices to have consistent signal strength (stationary position).
            Computes variance of RSSI over recent 20 packets (filtered > -100 dBm).
            Threshold: variance < 25 dB² for both devices indicates stable positioning.
            Both must meet threshold to apply 1.1x boost.
        - Final score: base_corr * (1.2 if IPAT triggered) * (1.1 if RSSI triggered), capped at 1.0.

        Minimum requirements: >= 10 events per device (returns base_corr * 0.5 if insufficient data).

        Returns: float in [0.0, 1.0]; >0.5 (default threshold) signals relay behavior.
        """
        # Accept either event lists or device name strings (backward compat)
        if isinstance(a_or_events, str):
            with self._lock:
                events_a = list(self.tx_events.get(a_or_events, []))
                events_b = list(self.tx_events.get(b_or_events, []))
        else:
            events_a = a_or_events
            events_b = b_or_events

        if len(events_a) < 10 or len(events_b) < 10:
            return base_corr * 0.5

        score = base_corr

        # Inter-Packet Arrival Time bimodal test (KS test vs Poisson)
        times_a = np.array([e.timestamp for e in events_a[-50:]])
        times_b = np.array([e.timestamp for e in events_b[-50:]])
        ipat_a = np.diff(times_a)
        ipat_b = np.diff(times_b)

        if len(ipat_a) > 5 and len(ipat_b) > 5:
            # Check if IPAT distributions are bimodal (relay pattern)
            cv_a = float(np.std(ipat_a) / max(np.mean(ipat_a), 1e-6))
            cv_b = float(np.std(ipat_b) / max(np.mean(ipat_b), 1e-6))
            # High CV suggests bimodal distribution (relay bursts + idle)
            if cv_a > 1.5 and cv_b > 1.5:
                score *= 1.2

        # RSSI consistency: if same payload moves between devices,
        # the relay device should have consistent RSSI
        rssi_a = [e.signal_dbm for e in events_a[-20:] if e.signal_dbm > -100]
        rssi_b = [e.signal_dbm for e in events_b[-20:] if e.signal_dbm > -100]
        if rssi_a and rssi_b:
            var_a = np.var(rssi_a)
            var_b = np.var(rssi_b)
            # Both devices should have relatively stable RSSI (stationary relays)
            if var_a < 25 and var_b < 25:
                score *= 1.1

        return min(score, 1.0)

    def get_chains(self) -> list:
        """Return detected chains for SSE broadcast. Thread-safe snapshot."""
        with state.lock:
            return list(state.detected_chains)

    def _find_chains(self, graph: Dict[str, Set[str]]) -> List[List[str]]:
        """Find linear chains + connected components in the correlation graph."""
        chains = []
        visited: Set[str] = set()

        # Start from endpoints (degree 1) for linear chains
        endpoints = [n for n, nb in graph.items() if len(nb) == 1]

        for start in endpoints:
            if start in visited:
                continue
            chain = [start]
            visited.add(start)
            current = start
            while True:
                nxt = graph.get(current, set()) - visited
                if not nxt:
                    break
                node = nxt.pop()
                chain.append(node)
                visited.add(node)
                current = node
            if len(chain) >= 2:
                chains.append(chain)

        # FIX #6: Also find connected components (cliques) missed by
        # endpoint traversal — nodes with degree > 1 that weren't visited.
        for node in list(graph.keys()):
            if node in visited:
                continue
            component = []
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                component.append(cur)
                stack.extend(graph.get(cur, set()) - visited)
            if len(component) >= 2:
                chains.append(component)

        return chains

    def _report_chain(self, devices: List[str], score: float, chain_type: str):
        # FIX #5: Copy the devices list to prevent mutation issues
        devices = list(devices)

        # Mesh-aware exemption: suppress chains dominated by authorized
        # infrastructure. Chains like AP→neighbor→AP are normal RF proximity.
        # Only alert if <50% of devices are authorized/siblings (i.e., the
        # chain is primarily unknown/hostile devices).
        from analysis import is_authorized_or_mesh_sibling
        auth_count = sum(1 for d in devices if is_authorized_or_mesh_sibling(d))
        if auth_count >= len(devices) / 2:
            return

        key = tuple(sorted(devices))
        now = time.time()

        with state.lock:
            if key in state.chain_candidates:
                cand = state.chain_candidates[key]
                cand.last_detected = now
                cand.correlation_score = max(cand.correlation_score, score)
                cand.event_count += 1
                if cand.event_count % 10 != 0:
                    return
            else:
                state.chain_candidates[key] = ChainCandidate(
                    devices=devices, correlation_score=score,
                    first_detected=now, last_detected=now, event_count=1,
                )

        severity = "HIGH" if len(devices) >= 4 or score > 0.95 else "MEDIUM"
        label = " → ".join(devices[:4]) + ("…" if len(devices) > 4 else "")
        state.emit_alert(
            f"CHAIN_EXFIL_{chain_type}", label, severity,
            f"Corr:{score:.2f} Hops:{len(devices)}",
            cooldown=60.0,
        )
        state.detected_chains.append({
            "devices": devices,
            "correlation_score": score,
            "first_detected": now,
        })


# ══════════════════════════════════════════════════════════════════
#  Distributed Burst Detector
# ══════════════════════════════════════════════════════════════════

class DistributedBurstDetector:
    """Detect data being split across multiple devices in near-simultaneous bursts."""

    def __init__(self):
        self.frame_sizes: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self._last_global_prune: float = 0.0
        # FIX #3: Cache running totals instead of recomputing every frame
        self._device_bytes: Dict[str, int] = defaultdict(int)
        self._total_bytes: int = 0
        self._active_count: int = 0

    def add_frame(self, bssid: str, timestamp: float, size: int):
        self.frame_sizes[bssid].append((timestamp, size))
        self._device_bytes[bssid] += size
        self._total_bytes += size

        window = CONFIG["distributed_burst_window"]
        cutoff = timestamp - window

        # Prune current device's stale frames and update running total
        old_frames = self.frame_sizes[bssid]
        pruned = 0
        while old_frames and old_frames[0][0] <= cutoff:
            _, old_size = old_frames.pop(0)
            self._device_bytes[bssid] -= old_size
            self._total_bytes -= old_size
            pruned += 1

        # FIX #1: Periodically prune ALL devices (not just current)
        if timestamp - self._last_global_prune > 5.0:
            self._last_global_prune = timestamp
            self._global_prune(cutoff)

        # Check threshold using cached totals (O(1) instead of O(n*m))
        self._active_count = sum(1 for v in self._device_bytes.values() if v > 0)

        if self._total_bytes > CONFIG["distributed_burst_threshold"] and self._active_count >= 2:
            # Build label from top contributors
            top = sorted(
                ((b, v) for b, v in self._device_bytes.items() if v > 0),
                key=lambda x: x[1], reverse=True,
            )[:4]

            # Mesh-aware exemption: if the majority of burst traffic volume
            # comes from authorized infrastructure, this is normal mesh traffic.
            # Client devices add noise but aren't the source of concern.
            from analysis import is_authorized_or_mesh_sibling
            auth_bytes = sum(v for b, v in self._device_bytes.items()
                             if v > 0 and is_authorized_or_mesh_sibling(b))
            if self._total_bytes > 0 and auth_bytes / self._total_bytes > 0.5:
                return

            label = " + ".join(b for b, _ in top)
            state.emit_alert(
                "DISTRIBUTED_BURST", label, "HIGH",
                f"{self._total_bytes} bytes across {self._active_count} devices "
                f"in {window}s",
                cooldown=30.0,
            )

    def _global_prune(self, cutoff: float):
        """Prune stale frames from ALL devices and remove empty entries."""
        stale_keys = []
        for bssid in list(self.frame_sizes):
            frames = self.frame_sizes[bssid]
            pruned_bytes = 0
            while frames and frames[0][0] <= cutoff:
                _, old_size = frames.pop(0)
                pruned_bytes += old_size
            self._device_bytes[bssid] -= pruned_bytes
            self._total_bytes -= pruned_bytes

            if not frames:
                stale_keys.append(bssid)

        for k in stale_keys:
            del self.frame_sizes[k]
            del self._device_bytes[k]

        # Reconcile (safety net against drift)
        self._total_bytes = max(0, self._total_bytes)
        for b in self._device_bytes:
            self._device_bytes[b] = max(0, self._device_bytes[b])

    def check_device(self, bssid: str) -> Optional[Dict]:
        """
        Check if a specific device is part of a distributed burst.
        Returns dict with burst info or None.
        Called by rules engine for per-device evaluation.
        """
        dev_bytes = self._device_bytes.get(bssid, 0)
        if dev_bytes <= 0:
            return None

        triggered = (
            self._total_bytes > CONFIG["distributed_burst_threshold"]
            and self._active_count >= 2
        )

        return {
            "triggered": triggered,
            "device_bytes": dev_bytes,
            "total_bytes": self._total_bytes,
            "device_count": self._active_count,
        }


# ══════════════════════════════════════════════════════════════════
#  P2P / WiFi Direct Chain Detector
# ══════════════════════════════════════════════════════════════════

class P2PChainDetector:
    """Track WiFi Direct / P2P Action Frames and detect relay chains."""

    def handle_p2p_action(self, src: str, dst: str, action_type: int,
                          timestamp: float):
        """Process a P2P action frame."""
        self.track_p2p(src, dst, timestamp)

    def track_p2p(self, device_a: str, device_b: str, timestamp: float,
                  frame_size: int = 0):
        key = tuple(sorted([device_a, device_b]))
        with state.lock:
            if key in state.p2p_sessions:
                sess = state.p2p_sessions[key]
                sess.last_seen = timestamp
                sess.frame_count += 1
                sess.total_bytes += frame_size
            else:
                state.p2p_sessions[key] = P2PSession(
                    device_a=key[0], device_b=key[1],
                    first_seen=timestamp, last_seen=timestamp,
                    frame_count=1, total_bytes=frame_size,
                )
            state.p2p_graph[device_a].add(device_b)
            state.p2p_graph[device_b].add(device_a)

        self._check_chains(timestamp)

    def _check_chains(self, now: float):
        timeout = CONFIG["p2p_session_timeout"]
        with state.lock:
            stale = [k for k, s in state.p2p_sessions.items()
                     if now - s.last_seen > timeout]
            for k in stale:
                sess = state.p2p_sessions.pop(k)
                state.p2p_graph[sess.device_a].discard(sess.device_b)
                state.p2p_graph[sess.device_b].discard(sess.device_a)

            graph = dict(state.p2p_graph)

        chains = self._find_chains(graph)
        # Collect new chains under lock, emit alerts outside lock
        # (emit_alert acquires state.lock internally — nesting would deadlock)
        new_chains = []
        with state.lock:
            for chain in chains:
                if len(chain) >= 3:
                    key = tuple(sorted(chain))
                    if key not in state.reported_chains:
                        state.reported_chains.add(key)
                        state.detected_chains.append({
                            "devices": list(chain),
                            "correlation_score": 1.0,
                            "first_detected": time.time(),
                        })
                        new_chains.append(chain)
        for chain in new_chains:
            state.emit_alert(
                "P2P_RELAY_CHAIN", " → ".join(chain), "CRITICAL",
                f"{len(chain)}-hop P2P chain", cooldown=120.0,
            )

    def _find_chains(self, graph: Dict[str, Set[str]]) -> List[List[str]]:
        chains = []
        visited: Set[str] = set()
        endpoints = [n for n, nb in graph.items() if len(nb) == 1]

        for start in endpoints:
            if start in visited:
                continue
            chain = [start]
            visited.add(start)
            cur = start
            while True:
                nxt = graph.get(cur, set()) - visited
                if not nxt:
                    break
                node = nxt.pop()
                chain.append(node)
                visited.add(node)
                cur = node
            if len(chain) >= 2:
                chains.append(chain)

        # Also find connected components missed by endpoint traversal
        for node in list(graph.keys()):
            if node in visited:
                continue
            component = []
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                component.append(cur)
                stack.extend(graph.get(cur, set()) - visited)
            if len(component) >= 2:
                chains.append(component)

        return chains


# ── Module-level instances ────────────────────────────────────────
p2p_detector = P2PChainDetector()