"""Aegis-6 Correlation Engine — multi-device chain / relay exfil detection."""

from __future__ import annotations

import time
import logging
import threading
import numpy as np
from collections import defaultdict
from typing import Dict, List, Set, Tuple, Optional

from config import CONFIG, typed_config
from state import state
from models import TransmitEvent, P2PSession, ChainCandidate

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Detect coordinated transmissions across devices by correlating timing patterns."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.tx_events: Dict[str, List[TransmitEvent]] = defaultdict(list)
        self.last_analysis: float = 0.0
        self.last_prune: float = 0.0
        self.analysis_interval: float = 10.0
        self.prune_interval: float = 5.0
        self.max_events_per_device: int = 500
        self.max_correlation_devices: int = 200
        self.min_events_for_correlation: int = 5

    def add_event(self, evt: TransmitEvent) -> None:
        with self._lock:
            self.tx_events[evt.bssid].append(evt)

        now = time.time()
        if now - self.last_prune > self.prune_interval:
            self.last_prune = now
            self._prune_events(now)
        if now - self.last_analysis > self.analysis_interval:
            self.last_analysis = now
            self._analyze()

    def _prune_events(self, now: float) -> None:
        tc = typed_config()
        cutoff = now - tc.correlation.window
        with self._lock:
            stale_keys = []
            for bssid in list(self.tx_events):
                events = self.tx_events[bssid]
                trim_idx = next((i for i, e in enumerate(events) if e.timestamp > cutoff), None)

                if trim_idx is None:
                    stale_keys.append(bssid)
                elif trim_idx > 0:
                    self.tx_events[bssid] = events[trim_idx:]

                if len(self.tx_events[bssid]) > self.max_events_per_device:
                    self.tx_events[bssid] = self.tx_events[bssid][-self.max_events_per_device:]

            for k in stale_keys:
                del self.tx_events[k]

    def _analyze(self) -> None:
        with self._lock:
            snapshot = {b: list(evts) for b, evts in self.tx_events.items()
                       if len(evts) >= self.min_events_for_correlation}

        devices = list(snapshot.keys())
        if len(devices) < 2:
            return

        if len(devices) > self.max_correlation_devices:
            devices = sorted(devices, key=lambda d: len(snapshot[d]), reverse=True)
            devices = devices[:self.max_correlation_devices]

        tc = typed_config()
        window = tc.correlation.window
        threshold = tc.correlation.threshold
        now = time.time()
        bin_size = 0.5
        n_bins = int(window / bin_size)

        vectors: Dict[str, np.ndarray] = {}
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

        correlations: Dict[Tuple[str, str], float] = {}
        relay_candidates: Dict[Tuple[str, str], dict] = {}
        bssids = list(vectors.keys())

        for i in range(len(bssids)):
            for j in range(i + 1, len(bssids)):
                # Use distinct names from the (a, b) str-tuple loop below
                # so mypy doesn't see a type-reuse conflict.
                v_a, v_b = vectors[bssids[i]], vectors[bssids[j]]
                norm = np.linalg.norm(v_a) * np.linalg.norm(v_b)
                if norm > 1e-10:
                    corr = float(np.dot(v_a, v_b) / norm)
                    if corr >= threshold:
                        correlations[(bssids[i], bssids[j])] = corr

                        ch_a = device_channels.get(bssids[i], set())
                        ch_b = device_channels.get(bssids[j], set())
                        if ch_a and ch_b and not ch_a.intersection(ch_b):
                            relay_score = self._compute_relay_score(
                                snapshot.get(bssids[i], []),
                                snapshot.get(bssids[j], []), corr)
                            if relay_score > 0.5:
                                relay_candidates[(bssids[i], bssids[j])] = {
                                    "relay_score": relay_score, "correlation": corr,
                                    "channels_a": ch_a, "channels_b": ch_b,
                                }

        from analysis import is_authorized_or_mesh_sibling
        for (dev_a, dev_b), info in relay_candidates.items():
            if is_authorized_or_mesh_sibling(dev_a) and is_authorized_or_mesh_sibling(dev_b):
                continue
            state.emit_alert(
                "CROSS_CHANNEL_RELAY", f"{dev_a} ↔ {dev_b}", "HIGH",
                f"Cross-channel relay: corr={info['correlation']:.2f}, "
                f"score={info['relay_score']:.2f}, ch_a={info['channels_a']}, ch_b={info['channels_b']}",
                cooldown=60.0,
            )

        if not correlations:
            return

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

    def _compute_relay_score(self, a_or_events: list | str, b_or_events: list | str,
                              base_corr: float) -> float:
        """Multi-factor relay likelihood score (0.0–1.0) for cross-channel device pairs."""
        if isinstance(a_or_events, str) and isinstance(b_or_events, str):
            with self._lock:
                events_a = list(self.tx_events.get(a_or_events, []))
                events_b = list(self.tx_events.get(b_or_events, []))
        elif isinstance(a_or_events, list) and isinstance(b_or_events, list):
            events_a, events_b = a_or_events, b_or_events
        else:
            return base_corr * 0.5

        if len(events_a) < 10 or len(events_b) < 10:
            return base_corr * 0.5

        score = base_corr

        times_a = np.array([e.timestamp for e in events_a[-50:]])
        times_b = np.array([e.timestamp for e in events_b[-50:]])
        ipat_a = np.diff(times_a)
        ipat_b = np.diff(times_b)

        if len(ipat_a) > 5 and len(ipat_b) > 5:
            cv_a = float(np.std(ipat_a) / max(np.mean(ipat_a), 1e-6))
            cv_b = float(np.std(ipat_b) / max(np.mean(ipat_b), 1e-6))
            if cv_a > 1.5 and cv_b > 1.5:
                score *= 1.2

        rssi_a = [e.signal_dbm for e in events_a[-20:] if e.signal_dbm > -100]
        rssi_b = [e.signal_dbm for e in events_b[-20:] if e.signal_dbm > -100]
        if rssi_a and rssi_b:
            var_a = np.var(rssi_a)
            var_b = np.var(rssi_b)
            if var_a < 25 and var_b < 25:
                score *= 1.1

        return min(score, 1.0)

    def get_chains(self) -> list[dict]:
        """Return detected chains for SSE broadcast. Thread-safe snapshot."""
        with state.lock:
            return list(state.detected_chains)

    def _find_chains(self, graph: Dict[str, Set[str]]) -> list[list[str]]:
        """Find linear chains and connected components in correlation graph."""
        chains = []
        visited: Set[str] = set()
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

    def _report_chain(self, devices: list[str], score: float, chain_type: str) -> None:
        devices = list(devices)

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

            state.detected_chains.append({
                "devices": devices, "correlation_score": score,
                "first_detected": now,
            })

        severity = "HIGH" if len(devices) >= 4 or score > 0.95 else "MEDIUM"
        label = " → ".join(devices[:4]) + ("…" if len(devices) > 4 else "")
        state.emit_alert(
            f"CHAIN_EXFIL_{chain_type}", label, severity,
            f"Corr:{score:.2f} Hops:{len(devices)}", cooldown=60.0,
        )


class DistributedBurstDetector:
    """Detect data split across multiple devices in near-simultaneous bursts."""

    def __init__(self) -> None:
        self.frame_sizes: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self._last_global_prune: float = 0.0
        self._device_bytes: Dict[str, int] = defaultdict(int)
        self._total_bytes: int = 0
        self._active_count: int = 0

    def add_frame(self, bssid: str, timestamp: float, size: int) -> None:
        self.frame_sizes[bssid].append((timestamp, size))
        self._device_bytes[bssid] += size
        self._total_bytes += size

        tc = typed_config()
        window = tc.exfil.distributed_burst_window
        cutoff = timestamp - window

        old_frames = self.frame_sizes[bssid]
        while old_frames and old_frames[0][0] <= cutoff:
            _, old_size = old_frames.pop(0)
            self._device_bytes[bssid] -= old_size
            self._total_bytes -= old_size

        if timestamp - self._last_global_prune > 5.0:
            self._last_global_prune = timestamp
            self._global_prune(cutoff)

        self._active_count = sum(1 for v in self._device_bytes.values() if v > 0)

        if self._total_bytes > tc.exfil.distributed_burst_threshold and self._active_count >= 2:
            top = sorted(
                ((b, v) for b, v in self._device_bytes.items() if v > 0),
                key=lambda x: x[1], reverse=True,
            )[:4]

            from analysis import is_authorized_or_mesh_sibling
            auth_bytes = sum(v for b, v in self._device_bytes.items()
                             if v > 0 and is_authorized_or_mesh_sibling(b))
            if self._total_bytes > 0 and auth_bytes / self._total_bytes > 0.5:
                return

            label = " + ".join(b for b, _ in top)
            state.emit_alert(
                "DISTRIBUTED_BURST", label, "HIGH",
                f"{self._total_bytes} bytes across {self._active_count} devices in {window}s",
                cooldown=30.0,
            )

    def _global_prune(self, cutoff: float) -> None:
        """Prune stale frames from all devices and remove empty entries."""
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

        self._total_bytes = max(0, self._total_bytes)
        for b in self._device_bytes:
            self._device_bytes[b] = max(0, self._device_bytes[b])

    def check_device(self, bssid: str) -> dict[str, int | bool] | None:
        """Check if a device is part of a distributed burst. Called by rules engine."""
        dev_bytes = self._device_bytes.get(bssid, 0)
        if dev_bytes <= 0:
            return None

        tc = typed_config()
        triggered = (
            self._total_bytes > tc.exfil.distributed_burst_threshold
            and self._active_count >= 2
        )

        return {
            "triggered": triggered, "device_bytes": dev_bytes,
            "total_bytes": self._total_bytes, "device_count": self._active_count,
        }


class P2PChainDetector:
    """Track WiFi Direct / P2P Action Frames and detect relay chains."""

    def handle_p2p_action(self, src: str, dst: str, action_type: int,
                          timestamp: float) -> None:
        """Process a P2P action frame."""
        self.track_p2p(src, dst, timestamp)

    def track_p2p(self, device_a: str, device_b: str, timestamp: float,
                  frame_size: int = 0) -> None:
        lo, hi = sorted([device_a, device_b])
        key: tuple[str, str] = (lo, hi)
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

    def _check_chains(self, now: float) -> None:
        tc = typed_config()
        timeout = tc.correlation.p2p_session_timeout
        with state.lock:
            stale = [k for k, s in state.p2p_sessions.items()
                     if now - s.last_seen > timeout]
            for k in stale:
                sess = state.p2p_sessions.pop(k)
                state.p2p_graph[sess.device_a].discard(sess.device_b)
                state.p2p_graph[sess.device_b].discard(sess.device_a)
            graph = dict(state.p2p_graph)

        chains = self._find_chains(graph)
        new_chains = []
        with state.lock:
            for chain in chains:
                if len(chain) >= 3:
                    key = tuple(sorted(chain))
                    if key not in state.reported_chains:
                        state.reported_chains.add(key)
                        state.detected_chains.append({
                            "devices": list(chain), "correlation_score": 1.0,
                            "first_detected": time.time(),
                        })
                        new_chains.append(chain)
        for chain in new_chains:
            state.emit_alert(
                "P2P_RELAY_CHAIN", " → ".join(chain), "CRITICAL",
                f"{len(chain)}-hop P2P chain", cooldown=120.0,
            )

    def _find_chains(self, graph: Dict[str, Set[str]]) -> list[list[str]]:
        """Find linear chains and connected components in P2P graph."""
        chains: list[list[str]] = []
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


p2p_detector = P2PChainDetector()
