"""
Adaptive Threshold Resolution — Environment Posture × Baseline Context.

Three-layer pipeline:
  1. Code defaults (config.py DEFAULTS)
  2. Environment posture (category-based multipliers)
  3. Baseline context (device density, SSID diversity scaling)

User overrides (aegis6.yaml / Settings API) always trump computed values.

See docs/ADR-001-adaptive-threshold-resolution.md for full architecture.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Threshold Categories
# ═══════════════════════════════════════════════════════════════════

# Categories determine HOW a threshold scales:
#   "attack"     — posture only (physics-based attack indicators)
#   "traffic"    — posture × device density
#   "behavioral" — posture × SSID/vendor diversity
#   "timing"     — posture only (cooldowns, windows)
#   "structural" — never scales (physics constants)
#   "policy"     — never scales (compliance flags)

THRESHOLD_REGISTRY: Dict[str, Tuple[str, type]] = {
    # ── Attack sensitivity ─────────────────────────────────────
    "deauth_threshold":                 ("attack",      int),
    "pmkid_attempt_threshold":          ("attack",      int),
    "mac_spoof_sn_threshold":           ("attack",      int),
    "mac_spoof_rssi_threshold":         ("attack",      int),
    "mac_spoof_rssi_jump_dbm":          ("attack",      int),
    "broadcast_reflection_threshold":   ("attack",      int),
    "port_steal_sn_threshold":          ("attack",      int),
    "adversarial_threshold":            ("attack",      int),
    "adversarial_severity_critical":    ("attack",      int),
    "adversarial_severity_high":        ("attack",      int),
    "quarantine_threshold":             ("attack",      int),
    "escalation_threshold":             ("attack",      int),
    "reassoc_flood_threshold":          ("attack",      int),

    # ── Traffic volume ─────────────────────────────────────────
    "burst_threshold":                  ("traffic",     int),
    "exfil_volume_threshold":           ("traffic",     int),
    "exfil_timing_burst_count":         ("traffic",     int),
    "gtk_abuse_floor":                  ("traffic",     int),
    "distributed_burst_threshold":      ("traffic",     int),
    "sustained_flow_min_frames":        ("traffic",     int),
    "sustained_flow_min_rate":          ("traffic",     int),
    "broadcast_relay_bc_threshold":     ("traffic",     int),
    "broadcast_relay_uc_threshold":     ("traffic",     int),
    "bimodal_min_frames":               ("traffic",     int),
    "port_steal_burst_threshold":       ("traffic",     int),

    # ── Behavioral ─────────────────────────────────────────────
    "karma_ssid_threshold":             ("behavioral",  int),
    "signal_variance_threshold":        ("behavioral",  int),
    "rapid_hop_min_channels":           ("behavioral",  int),
    "hidden_ssid_cluster_min":          ("behavioral",  int),
    "covert_channel_min_indicators":    ("behavioral",  int),
    "shared_probe_min_devices":         ("behavioral",  int),
    "rogue_mesh_score_threshold":       ("behavioral",  int),
    "rogue_mesh_threshold":             ("behavioral",  int),
    "jitter_threshold":                 ("behavioral",  float),
    "covert_beacon_jitter_threshold":   ("behavioral",  float),
    "covert_sn_gap_min_pattern":        ("behavioral",  int),
    "behavioral_rssi_erratic_threshold": ("behavioral", int),
    "slow_burn_min_hits":               ("behavioral",  int),
    "alert_group_min_size":             ("behavioral",  int),
    "cross_detection_min_types":        ("behavioral",  int),
    "heartbeat_min_devices":            ("behavioral",  int),

    # ── Timing ─────────────────────────────────────────────────
    "alert_cooldown":                   ("timing",      int),
    "correlation_window":               ("timing",      int),
    "deauth_window":                    ("timing",      int),
    "alert_group_window":               ("timing",      int),
    "escalation_window":                ("timing",      int),
    "escalation_cooldown":              ("timing",      int),
    "quarantine_window":                ("timing",      int),
    "quarantine_duration":              ("timing",      int),
    "startup_grace_period":             ("timing",      int),
    "airsnitch_alert_cooldown":         ("timing",      int),
    "rapid_hop_min_window":             ("timing",      int),
    "rapid_hop_max_window":             ("timing",      int),
    "slow_burn_window":                 ("timing",      int),
    "cross_detection_window":           ("timing",      int),

    # ── Structural (never scales) ──────────────────────────────
    "signal_history_window":            ("structural",  int),
    "hidden_ssid_rssi_proximity_dbm":   ("structural",  int),
    "hidden_ssid_timing_window":        ("structural",  int),
    "broadcast_rate_history_min":       ("structural",  int),
    "sn_gap_modulo":                    ("structural",  int),
    "sn_gap_backward_threshold":        ("structural",  int),
    "sn_transition_min":                ("structural",  int),
    "mesh_frame_size_small":            ("structural",  int),
    "mesh_frame_size_large":            ("structural",  int),
    "clock_skew_min_samples":           ("structural",  int),
    "clock_skew_similarity_ppm":        ("structural",  float),
    "clock_skew_confidence_threshold":  ("structural",  float),
    "clock_skew_swap_threshold_ppm":    ("structural",  float),
    "beacon_hash_change_threshold":     ("structural",  int),
    "identity_fp_similarity_threshold": ("structural",  float),
    "cross_proto_link_threshold":       ("structural",  float),
    "cross_proto_rssi_corr_threshold":  ("structural",  float),
    "gtk_abuse_rate_multiplier":        ("structural",  float),
    "mac_spoof_min_indicators":         ("structural",  int),
}


# ═══════════════════════════════════════════════════════════════════
#  Environment Multipliers
# ═══════════════════════════════════════════════════════════════════
# < 1.0 = more sensitive (fires sooner)
# = 1.0 = corporate baseline (reference)
# > 1.0 = less sensitive (tolerates more)

ENV_MULTIPLIERS: Dict[str, Dict[str, float]] = {
    "secure_facility": {
        "attack":      0.3,
        "traffic":     0.4,
        "behavioral":  0.5,
        "timing":      0.3,   # shorter cooldowns, faster alerts
    },
    "corporate": {
        "attack":      1.0,
        "traffic":     1.0,
        "behavioral":  1.0,
        "timing":      1.0,
    },
    "conference": {
        "attack":      2.5,
        "traffic":     3.0,
        "behavioral":  2.0,
        "timing":      2.0,
    },
    "field_ops": {
        "attack":      0.5,
        "traffic":     0.6,
        "behavioral":  0.6,
        "timing":      0.5,
    },
    "home_lab": {
        "attack":      2.0,
        "traffic":     2.0,
        "behavioral":  1.5,
        "timing":      2.0,
    },
}


# ═══════════════════════════════════════════════════════════════════
#  Baseline Context
# ═══════════════════════════════════════════════════════════════════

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
        """Scale traffic thresholds by device density.

        More devices = more normal traffic volume = raise thresholds.
        Breakpoints calibrated from real deployments:
          <10  devices: small home/lab
          10-50: typical office floor
          50-200: large enterprise / conference wing
          200+: stadium / expo hall
        """
        if self.device_count < 10:
            return 0.8
        elif self.device_count < 50:
            return 1.0
        elif self.device_count < 200:
            return 1.0 + (self.device_count - 50) / 300   # 1.0 → 1.5
        else:
            return 1.5 + (self.device_count - 200) / 400   # 1.5 → 2.0+
            # cap at 3.0 to avoid absurd thresholds

    @property
    def ssid_factor(self) -> float:
        """Scale SSID-based thresholds by SSID diversity.

        Environments with many legitimate SSIDs (enterprise multi-VLAN,
        conference hotspots) need higher karma/SSID-pool thresholds.
        Reference: 15 SSIDs = corporate normal = 1.0x.
        """
        return max(0.8, self.ssid_count / 15.0)

    @property
    def mesh_factor(self) -> float:
        """Scale mesh-related thresholds by detected mesh density.

        Environments with known mesh infrastructure need wider tolerance
        for hidden SSIDs, same-OUI clusters, and broadcast relay.
        """
        if self.mesh_cluster_count == 0:
            return 1.0
        elif self.mesh_cluster_count <= 2:
            return 1.3
        else:
            return 1.5 + min(self.mesh_cluster_count - 2, 5) * 0.1


def compute_baseline_context(baseline: Optional[dict[str, Any]]) -> Optional[BaselineContext]:  # type: ignore
    """Derive BaselineContext from a loaded baseline dict.

    Args:
        baseline: The active baseline dict (state.active_baseline)

    Returns:
        BaselineContext if baseline is valid, None otherwise.
    """
    if not baseline:
        return None

    devices = baseline.get("devices", {})
    if not devices:
        return None

    ssids = set()
    ouis = set()
    channels = set()
    open_ssids = set()
    signals = []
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

        for ch in info.get("channels", []):
            channels.add(ch)

        sig = info.get("avg_signal")
        if sig is not None and sig > -100:
            signals.append(sig)

    # Mesh clusters: OUI groups with 3+ members
    mesh_clusters = sum(1 for count in oui_counts.values() if count >= 3)

    # Signal statistics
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


# ═══════════════════════════════════════════════════════════════════
#  Resolution Engine
# ═══════════════════════════════════════════════════════════════════

# Track provenance: why each threshold has its current value
_provenance: Dict[str, str] = {}      # key → "user" | "environment" | "baseline" | "default"
_resolved_cache: Dict[str, Any] = {}  # key → last resolved value


def resolve_threshold(
    key: str,
    defaults: dict[str, Any],
    user_overrides: Set[str],
    environment: str = "corporate",
    baseline_ctx: Optional[BaselineContext] = None,
) -> Tuple[Any, str]:  # type: ignore
    """Resolve a single threshold through the pipeline.

    Returns:
        (effective_value, source) where source is one of:
        "user", "environment+baseline", "environment", "default"
    """
    # Layer 3: User override always wins
    if key in user_overrides:
        return defaults.get(key), "user"

    # Not in registry → don't scale, return default
    entry = THRESHOLD_REGISTRY.get(key)
    if not entry:
        return defaults.get(key), "default"

    category, dtype = entry
    default_val = defaults.get(key)
    if default_val is None:
        return None, "default"

    # Structural and policy never scale
    if category in ("structural", "policy"):
        return default_val, "default"

    # Layer 1: Environment multiplier
    env_mults = ENV_MULTIPLIERS.get(environment, ENV_MULTIPLIERS["corporate"])
    env_mult = env_mults.get(category, 1.0)

    # Layer 2: Baseline adjustment
    baseline_mult = 1.0
    source = "environment"
    if baseline_ctx:
        if category == "traffic":
            baseline_mult = baseline_ctx.density_factor
            source = "environment+baseline"
        elif category == "behavioral":
            # Use SSID factor for SSID-related thresholds, density for others
            ssid_keys = {"karma_ssid_threshold", "hidden_ssid_cluster_min",
                         "shared_probe_min_devices", "covert_sn_gap_min_pattern"}
            if key in ssid_keys:
                baseline_mult = baseline_ctx.ssid_factor
            else:
                baseline_mult = baseline_ctx.density_factor
            source = "environment+baseline"

    # Compute effective value
    raw = float(default_val) * env_mult * baseline_mult

    # Clamp: never go below 1 for int thresholds, never negative
    if dtype == int:
        effective = max(1, int(round(raw)))
    elif dtype == float:
        effective = max(0.01, round(raw, 2))
    else:
        effective = raw

    # If nothing changed, it's still "default"
    if env_mult == 1.0 and baseline_mult == 1.0:
        source = "default"

    return effective, source


def resolve_all(
    config: dict[str, Any],
    defaults: dict[str, Any],
    user_overrides: Set[str],
    environment: str = "corporate",
    baseline_ctx: Optional[BaselineContext] = None,
) -> Dict[str, str]:  # type: ignore
    """Resolve all registered thresholds and update config in-place.

    Args:
        config: The live CONFIG dict to update.
        defaults: The DEFAULTS dict (code defaults).
        user_overrides: Set of keys explicitly set by the user.
        environment: Current deployment environment key.
        baseline_ctx: Computed baseline context (or None).

    Returns:
        Dict of {key: source} provenance for all resolved thresholds.
    """
    global _provenance, _resolved_cache

    provenance = {}
    changes = []

    for key in THRESHOLD_REGISTRY:
        if key not in defaults:
            continue  # threshold registered but not in defaults (future-proofing)

        # User overrides: preserve the value already in config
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
        for key, old, new, src in changes[:10]:  # log first 10
            logger.debug(f"  {key}: {old} → {new} ({src})")
        if len(changes) > 10:
            logger.debug(f"  ... and {len(changes) - 10} more")

    return provenance


def get_provenance() -> Dict[str, str]:  # type: ignore
    """Return the provenance map from the last resolve_all() call."""
    return dict(_provenance)


def get_threshold_detail(key: str, config: dict[str, Any], defaults: dict[str, Any]) -> dict[str, Any]:  # type: ignore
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


def get_all_threshold_details(config: dict[str, Any], defaults: dict[str, Any]) -> list[dict[str, Any]]:  # type: ignore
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
) -> Dict[str, Any]:  # type: ignore
    """Preview what thresholds would be for a given environment.

    Does NOT modify CONFIG — returns a preview dict.
    """
    preview = {}
    empty_overrides: Set[str] = set()

    for key in THRESHOLD_REGISTRY:
        if key not in defaults:
            continue
        effective, source = resolve_threshold(
            key, defaults, empty_overrides, environment, baseline_ctx
        )
        if effective is not None:
            preview[key] = {
                "value": effective,
                "default": defaults[key],
                "source": source,
                "changed": effective != defaults[key],
            }

    return preview


# ═══════════════════════════════════════════════════════════════════
#  Field Validation — structured snapshots for tuning multipliers
# ═══════════════════════════════════════════════════════════════════

def resolution_snapshot(
    config: dict[str, Any],
    defaults: dict[str, Any],
    environment: str,
    baseline_ctx: Optional[BaselineContext] = None,
) -> dict[str, Any]:  # type: ignore
    """Produce a structured snapshot of the current threshold state.

    Designed for field validation: log these periodically so operators
    (or future analysis scripts) can evaluate multiplier effectiveness.

    Returns a dict suitable for JSON serialization and logging.
    """
    import time

    snapshot = {
        "timestamp": time.time(),
        "environment": environment,
        "baseline_active": baseline_ctx is not None,
        "baseline_metrics": None,
        "provenance_summary": {},
        "category_summary": {},
        "thresholds": {},
    }

    # Baseline metrics (if active)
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

    # Per-threshold detail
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

    # Provenance counts
    for source in _provenance.values():
        snapshot["provenance_summary"][source] = snapshot["provenance_summary"].get(source, 0) + 1

    # Category summaries: avg ratio per category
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
) -> dict[str, Any]:  # type: ignore
    """Log a resolution snapshot at INFO level for field validation.

    Call after resolve_all() with the same parameters.
    Returns the snapshot dict (also logged as structured JSON).
    """
    snap = resolution_snapshot(config, defaults, environment, baseline_ctx)
    snap["trigger"] = trigger

    # Structured log line for easy grep/parse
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
