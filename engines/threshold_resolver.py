"""Adaptive Threshold Resolution — Environment Posture × Baseline Context."""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set, Tuple

logger = logging.getLogger(__name__)

# Categories: "attack" (posture only), "traffic" (posture×density), "behavioral" (posture×diversity),
# "timing" (posture only), "structural" (never scales), "policy" (never scales)

THRESHOLD_REGISTRY: Dict[str, Tuple[str, type]] = {
    "deauth_threshold": ("attack", int),
    "pmkid_attempt_threshold": ("attack", int),
    "mac_spoof_sn_threshold": ("attack", int),
    "mac_spoof_rssi_threshold": ("attack", int),
    "mac_spoof_rssi_jump_dbm": ("attack", int),
    "broadcast_reflection_threshold": ("attack", int),
    "port_steal_sn_threshold": ("attack", int),
    "adversarial_threshold": ("attack", int),
    "adversarial_severity_critical": ("attack", int),
    "adversarial_severity_high": ("attack", int),
    "quarantine_threshold": ("attack", int),
    "escalation_threshold": ("attack", int),
    "reassoc_flood_threshold": ("attack", int),
    "auth_flood_threshold": ("attack", int),
    "chan_switch_detection_threshold": ("attack", int),
    "wps_bruteforce_threshold": ("attack", int),
    "krack_msg3_threshold": ("attack", int),
    "beacon_spoof_rssi_variance": ("behavioral", int),
    "burst_threshold": ("traffic", int),
    "exfil_volume_threshold": ("traffic", int),
    "exfil_timing_burst_count": ("traffic", int),
    "gtk_abuse_floor": ("traffic", int),
    "distributed_burst_threshold": ("traffic", int),
    "sustained_flow_min_frames": ("traffic", int),
    "sustained_flow_min_rate": ("traffic", int),
    "broadcast_relay_bc_threshold": ("traffic", int),
    "broadcast_relay_uc_threshold": ("traffic", int),
    "bimodal_min_frames": ("traffic", int),
    "port_steal_burst_threshold": ("traffic", int),
    "karma_ssid_threshold": ("behavioral", int),
    "signal_variance_threshold": ("behavioral", int),
    "rapid_hop_min_channels": ("behavioral", int),
    "hidden_ssid_cluster_min": ("behavioral", int),
    "covert_channel_min_indicators": ("behavioral", int),
    "shared_probe_min_devices": ("behavioral", int),
    "rogue_mesh_score_threshold": ("behavioral", int),
    "rogue_mesh_threshold": ("behavioral", int),
    "jitter_threshold": ("behavioral", float),
    "covert_beacon_jitter_threshold": ("behavioral", float),
    "covert_sn_gap_min_pattern": ("behavioral", int),
    "behavioral_rssi_erratic_threshold": ("behavioral", int),
    "slow_burn_min_hits": ("behavioral", int),
    "alert_group_min_size": ("behavioral", int),
    "cross_detection_min_types": ("behavioral", int),
    "heartbeat_min_devices": ("behavioral", int),
    "alert_cooldown": ("timing", int),
    "correlation_window": ("timing", int),
    "deauth_window": ("timing", int),
    "alert_group_window": ("timing", int),
    "escalation_window": ("timing", int),
    "escalation_cooldown": ("timing", int),
    "quarantine_window": ("timing", int),
    "quarantine_duration": ("timing", int),
    "startup_grace_period": ("timing", int),
    "airsnitch_alert_cooldown": ("timing", int),
    "rapid_hop_min_window": ("timing", int),
    "rapid_hop_max_window": ("timing", int),
    "slow_burn_window": ("timing", int),
    "cross_detection_window": ("timing", int),
    "signal_history_window": ("structural", int),
    "hidden_ssid_rssi_proximity_dbm": ("structural", int),
    "hidden_ssid_timing_window": ("structural", int),
    "broadcast_rate_history_min": ("structural", int),
    "sn_gap_modulo": ("structural", int),
    "sn_gap_backward_threshold": ("structural", int),
    "sn_transition_min": ("structural", int),
    "mesh_frame_size_small": ("structural", int),
    "mesh_frame_size_large": ("structural", int),
    "clock_skew_min_samples": ("structural", int),
    "clock_skew_similarity_ppm": ("structural", float),
    "clock_skew_confidence_threshold": ("structural", float),
    "clock_skew_swap_threshold_ppm": ("structural", float),
    "beacon_hash_change_threshold": ("structural", int),
    "identity_fp_similarity_threshold": ("structural", float),
    "cross_proto_link_threshold": ("structural", float),
    "cross_proto_rssi_corr_threshold": ("structural", float),
    "gtk_abuse_rate_multiplier": ("structural", float),
    "mac_spoof_min_indicators": ("structural", int),
}

ENV_MULTIPLIERS: Dict[str, Dict[str, float]] = {
    "secure_facility": {"attack": 0.3, "traffic": 0.4, "behavioral": 0.5, "timing": 0.3},
    "corporate": {"attack": 1.0, "traffic": 1.0, "behavioral": 1.0, "timing": 1.0},
    "conference": {"attack": 2.5, "traffic": 3.0, "behavioral": 2.0, "timing": 2.0},
    "field_ops": {"attack": 0.5, "traffic": 0.6, "behavioral": 0.6, "timing": 0.5},
    "home_lab": {"attack": 2.0, "traffic": 2.0, "behavioral": 1.5, "timing": 2.0},
}

# ── Density-aware threshold scaling ─────────────────────────────────────
# Real-time AP density adjusts rate-based thresholds independently of
# the static deployment environment multiplier.  Both are applied
# multiplicatively: effective = base * env_multiplier * density_multiplier.
#
# Density classification uses AP-only count (beacon_seen=True devices)
# to avoid inflating thresholds with client/BLE device counts.

DENSITY_BANDS = [
    # (max_aps, label, multiplier)
    (10,  "sparse",      1.0),
    (30,  "moderate",    2.0),
    (80,  "dense",       4.0),
    (999, "ultra_dense", 8.0),
]

# Which threshold categories should scale with density.
# Attack thresholds (deauth counts, etc.) should NOT scale — attack volume
# doesn't increase linearly with AP count. Only traffic-based thresholds scale.
DENSITY_SCALED_CATEGORIES = {"traffic"}

_provenance: Dict[str, str] = {}
_resolved_cache: Dict[str, Any] = {}


@dataclass
class BaselineContext:
    """Computed metrics from an active baseline snapshot."""
    device_count: int = 0
    ssid_count: int = 0
    vendor_count: int = 0
    open_ssid_count: int = 0
    channel_count: int = 0
    avg_signal: float = -70.0
    signal_spread: float = 15.0
    mesh_cluster_count: int = 0

    @property
    def density_factor(self) -> float:
        """Scale thresholds by device density (10→1.5, 200→2.0)."""
        if self.device_count < 10:
            return 0.8
        elif self.device_count < 50:
            return 1.0
        elif self.device_count < 200:
            return 1.0 + (self.device_count - 50) / 300
        else:
            return min(3.0, 1.5 + (self.device_count - 200) / 400)

    @property
    def ssid_factor(self) -> float:
        """Scale SSID thresholds by SSID diversity (reference: 15 SSIDs = 1.0x)."""
        return max(0.8, self.ssid_count / 15.0)

    @property
    def mesh_factor(self) -> float:
        """Scale mesh thresholds by detected mesh density."""
        if self.mesh_cluster_count == 0:
            return 1.0
        elif self.mesh_cluster_count <= 2:
            return 1.3
        else:
            return 1.5 + min(self.mesh_cluster_count - 2, 5) * 0.1


def compute_baseline_context(baseline: Optional[dict[str, Any]]) -> Optional[BaselineContext]:
    """Derive BaselineContext from a loaded baseline dict."""
    if not baseline:
        return None

    devices = baseline.get("devices", {})
    if not devices:
        return None

    ssids, ouis, channels, open_ssids, signals = set(), set(), set(), set(), []
    oui_counts: Dict[str, int] = {}

    for bssid, info in devices.items():
        ssid = info.get("ssid", "")
        if ssid:
            ssids.add(ssid)
            if info.get("security", "OPEN") == "OPEN":
                open_ssids.add(ssid)

        if len(bssid) >= 8:
            oui = bssid[:8].upper()
            ouis.add(oui)
            oui_counts[oui] = oui_counts.get(oui, 0) + 1

        channels.update(info.get("channels", []))

        sig = info.get("avg_signal")
        if sig is not None and sig > -100:
            signals.append(sig)

    mesh_clusters = sum(1 for count in oui_counts.values() if count >= 3)
    avg_sig = sum(signals) / len(signals) if signals else -70.0
    sig_spread = 15.0
    if len(signals) >= 2:
        mean = avg_sig
        sig_spread = math.sqrt(sum((s - mean) ** 2 for s in signals) / len(signals))

    return BaselineContext(
        device_count=len(devices),
        ssid_count=len(ssids),
        vendor_count=len(ouis),
        open_ssid_count=len(open_ssids),
        channel_count=len(channels),
        avg_signal=avg_sig,
        signal_spread=sig_spread,
        mesh_cluster_count=mesh_clusters,
    )


def classify_density(ap_count: int) -> tuple[str, float]:
    """Classify environment density and return (label, multiplier)."""
    for max_aps, label, mult in DENSITY_BANDS:
        if ap_count <= max_aps:
            return label, mult
    return "ultra_dense", 8.0


def resolve_threshold(
    key: str,
    defaults: dict[str, Any],
    user_overrides: Set[str],
    environment: str = "corporate",
    baseline_ctx: Optional[BaselineContext] = None,
    density_ap_count: Optional[int] = None,
) -> Tuple[Any, str]:
    """Resolve a single threshold through the pipeline."""
    if key in user_overrides:
        return defaults.get(key), "user"

    entry = THRESHOLD_REGISTRY.get(key)
    if not entry:
        return defaults.get(key), "default"

    category, dtype = entry
    default_val = defaults.get(key)
    if default_val is None:
        return None, "default"

    if category in ("structural", "policy"):
        return default_val, "default"

    env_mults = ENV_MULTIPLIERS.get(environment, ENV_MULTIPLIERS["corporate"])
    env_mult = env_mults.get(category, 1.0)

    baseline_mult = 1.0
    density_mult = 1.0
    source = "environment"
    if baseline_ctx:
        if category == "traffic":
            baseline_mult = baseline_ctx.density_factor
            source = "environment+baseline"
        elif category == "behavioral":
            ssid_keys = {"karma_ssid_threshold", "hidden_ssid_cluster_min",
                         "shared_probe_min_devices", "covert_sn_gap_min_pattern"}
            baseline_mult = baseline_ctx.ssid_factor if key in ssid_keys else baseline_ctx.density_factor
            source = "environment+baseline"

    # Apply real-time density multiplier for rate-based categories (after env multiplier)
    if density_ap_count is not None and category in DENSITY_SCALED_CATEGORIES:
        _, density_mult = classify_density(density_ap_count)

    raw = float(default_val) * env_mult * baseline_mult * density_mult
    effective: int | float
    if dtype == int:
        effective = max(1, int(round(raw)))
    elif dtype == float:
        effective = max(0.01, round(raw, 2))
    else:
        effective = raw

    if env_mult == 1.0 and baseline_mult == 1.0:
        source = "default"

    return effective, source


def resolve_all(
    config: dict[str, Any],
    defaults: dict[str, Any],
    user_overrides: Set[str],
    environment: str = "corporate",
    baseline_ctx: Optional[BaselineContext] = None,
) -> Dict[str, str]:
    """Resolve all registered thresholds and update config in-place."""
    global _provenance, _resolved_cache

    provenance = {}
    changes = []

    for key in THRESHOLD_REGISTRY:
        if key not in defaults:
            continue

        if key in user_overrides:
            provenance[key] = "user"
            continue

        effective, source = resolve_threshold(
            key, defaults, user_overrides, environment, baseline_ctx
        )
        if effective is None:
            continue

        old_val = config.get(key)
        if old_val != effective:
            changes.append((key, old_val, effective, source))
            config[key] = effective

        provenance[key] = source

    _provenance = provenance
    _resolved_cache = {k: config.get(k) for k in THRESHOLD_REGISTRY if k in config}

    if changes:
        logger.info(
            f"Threshold resolution: env={environment}, "
            f"baseline={'active' if baseline_ctx else 'none'}, "
            f"{len(changes)} thresholds updated"
        )
        for key, old, new, src in changes[:10]:
            logger.debug(f"  {key}: {old} → {new} ({src})")
        if len(changes) > 10:
            logger.debug(f"  ... and {len(changes) - 10} more")

    return provenance


def get_provenance() -> Dict[str, str]:
    """Return the provenance map from the last resolve_all() call."""
    return dict(_provenance)


def get_threshold_detail(key: str, config: dict[str, Any], defaults: dict[str, Any]) -> dict[str, Any]:
    """Return detailed info about a single threshold for the API."""
    entry = THRESHOLD_REGISTRY.get(key)
    category = entry[0] if entry else "unregistered"
    return {
        "key": key,
        "effective": config.get(key),
        "default": defaults.get(key),
        "category": category,
        "source": _provenance.get(key, "unknown"),
        "scales": category not in ("structural", "policy", "unregistered"),
    }


def get_all_threshold_details(config: dict[str, Any], defaults: dict[str, Any]) -> list[dict[str, Any]]:
    """Return details for all registered thresholds."""
    return [
        get_threshold_detail(key, config, defaults)
        for key in sorted(THRESHOLD_REGISTRY)
        if key in defaults
    ]


def preview_environment(
    defaults: dict[str, Any],
    environment: str,
    baseline_ctx: Optional[BaselineContext] = None,
) -> Dict[str, Any]:
    """Preview thresholds for a given environment without modifying CONFIG."""
    preview = {}
    for key in THRESHOLD_REGISTRY:
        if key not in defaults:
            continue
        effective, source = resolve_threshold(key, defaults, set(), environment, baseline_ctx)
        if effective is not None:
            preview[key] = {
                "value": effective,
                "default": defaults[key],
                "source": source,
                "changed": effective != defaults[key],
            }
    return preview


def resolution_snapshot(
    config: dict[str, Any],
    defaults: dict[str, Any],
    environment: str,
    baseline_ctx: Optional[BaselineContext] = None,
) -> dict[str, Any]:
    """Produce a structured snapshot of current threshold state for field validation."""
    import time

    snapshot: dict[str, Any] = {
        "timestamp": time.time(),
        "environment": environment,
        "baseline_active": baseline_ctx is not None,
        "baseline_metrics": None,
        "provenance_summary": {},
        "category_summary": {},
        "thresholds": {},
    }

    if baseline_ctx:
        snapshot["baseline_metrics"] = {
            "device_count": baseline_ctx.device_count,
            "ssid_count": baseline_ctx.ssid_count,
            "vendor_count": baseline_ctx.vendor_count,
            "density_factor": round(baseline_ctx.density_factor, 3),
            "ssid_factor": round(baseline_ctx.ssid_factor, 3),
            "mesh_factor": round(baseline_ctx.mesh_factor, 3),
            "mesh_clusters": baseline_ctx.mesh_cluster_count,
        }

    for key in sorted(THRESHOLD_REGISTRY):
        if key not in defaults:
            continue
        entry = THRESHOLD_REGISTRY[key]
        cat = entry[0]
        effective = config.get(key, defaults[key])
        default = defaults[key]
        source = _provenance.get(key, "unknown")

        ratio = round(effective / default, 3) if default else None
        snapshot["thresholds"][key] = {
            "effective": effective,
            "default": default,
            "ratio": ratio,
            "category": cat,
            "source": source,
        }

    for source in _provenance.values():
        snapshot["provenance_summary"][source] = snapshot["provenance_summary"].get(source, 0) + 1

    cat_ratios: Dict[str, list] = {}
    for info in snapshot["thresholds"].values():
        if info["ratio"] is not None and info["category"] not in ("structural", "policy"):
            cat_ratios.setdefault(info["category"], []).append(info["ratio"])

    for cat, ratios in cat_ratios.items():
        snapshot["category_summary"][cat] = {
            "count": len(ratios),
            "avg_ratio": round(sum(ratios) / len(ratios), 3),
            "min_ratio": round(min(ratios), 3),
            "max_ratio": round(max(ratios), 3),
        }

    return snapshot


def log_resolution_snapshot(
    config: dict[str, Any],
    defaults: dict[str, Any],
    environment: str,
    baseline_ctx: Optional[BaselineContext] = None,
    trigger: str = "manual",
) -> dict[str, Any]:
    """Log a resolution snapshot at INFO level for field validation."""
    snap = resolution_snapshot(config, defaults, environment, baseline_ctx)
    snap["trigger"] = trigger

    logger.debug(
        f"THRESHOLD_SNAPSHOT trigger={trigger} env={environment} "
        f"baseline={'active' if baseline_ctx else 'none'} "
        f"provenance={snap['provenance_summary']}"
    )
    for cat, summary in snap["category_summary"].items():
        logger.debug(
            f"  {cat}: avg_ratio={summary['avg_ratio']} "
            f"range=[{summary['min_ratio']}, {summary['max_ratio']}] "
            f"n={summary['count']}"
        )

    return snap
