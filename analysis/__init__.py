"""
Aegis-6 Analysis — core device analysis, channel tables, MAC clustering,
timing analysis, learning mode, and clock skew.

Detection, parsing, and utility functions have been extracted to:
  parsers/wifi6.py    — HE capabilities, radiotap, trigger frames
  parsers/rsn.py      — RSN/security/MFP parsing
  parsers/ie.py       — IE fingerprinting, beacon element hashing, SSID
  detection/mesh.py   — Mesh network detection (vendor cluster, heartbeat, etc.)
  detection/exfil.py  — Exfiltration and sustained flow detection
  detection/deauth.py — Deauth flood detection and statistics
  detection/airsnitch.py — Layer 2 attacks (GTK, port steal, gateway bounce, etc.)
  detection/anomaly.py   — Evil twin, karma, signal, slow burn, cross-detection
  utils/distance.py      — FSPL distance estimation

Core analysis functions are split into sub-modules:
  analysis/channels.py        — Channel tables, frequency mapping
  analysis/serialization.py   — Device serialization for API/SSE
  analysis/entropy.py         — Byte-level entropy
  analysis/fingerprint.py     — MAC fingerprinting & clustering
  analysis/timing.py          — Inter-frame timing analysis
  analysis/mac_utils.py       — MAC randomization, authorized/mesh siblings
  analysis/vendor_clusters.py — Vendor cluster info
  analysis/learning.py        — Learning mode baseline capture
  analysis/clock_skew.py      — TSF clock skew fingerprinting

All extracted functions are re-exported here for backward compatibility.
"""
from __future__ import annotations

import time  # noqa: F401 — needed by tests that patch analysis.time
import logging
import numpy as np  # noqa: F401 — needed by tests that patch analysis.np

from config import CONFIG  # noqa: F401 — needed by tests that patch analysis.CONFIG
from state import state  # noqa: F401 — needed by tests that patch analysis.state
from models import MACFingerprint  # noqa: F401

logger = logging.getLogger(__name__)  # noqa: F841


# ═══════════════════════════════════════════════════════════════════
#  Re-exports from parsers, detection, utils
# ═══════════════════════════════════════════════════════════════════

# parsers
from parsers.wifi6 import (  # noqa: F401
    parse_he_capabilities, parse_he_operation, parse_twt_info,
    parse_he_capabilities_full, parse_radiotap_he,
    parse_trigger_frame, track_trigger_patterns,
    check_twt_anomaly, track_bss_color,
)
from parsers.rsn import parse_mfp, parse_security, parse_rsn_details  # noqa: F401
from parsers.ie import (  # noqa: F401
    get_ssid, ie_fingerprint_hash, beacon_element_hash, extract_wps_uuid,
)

# detection
from detection.mesh import (  # noqa: F401
    check_mesh_beacon, check_mesh_action_frame,
    _MESH_PLATFORM_OUIS, _KNOWN_MESH_IE_OUIS,
    _get_oui_prefix, is_known_mesh_oui,
    track_vendor_cluster, check_vendor_cluster,
    track_broadcast_relay, check_broadcast_relay_pattern,
    check_mesh_vendor_ie, check_esp_mesh_vendor_ie,
    check_coordinated_heartbeat, track_periodic_frame,
    track_dual_role, check_dual_role_device,
    check_ie_fingerprint_mesh, track_new_ap, check_multi_channel_mesh,
    track_frame_size, check_frame_size_bimodal,
    detect_easymesh_ie, build_mesh_clusters, eval_suspicious_mesh,
    check_rssi_spatial_consistency,
)
from detection.exfil import (  # noqa: F401
    check_exfil_pattern, track_sustained_flow, check_sustained_flow,
)
from detection.deauth import check_deauth_flood, get_deauth_statistics  # noqa: F401
from detection.airsnitch import (  # noqa: F401
    _SEQ_ANOMALY_WINDOW,
    update_seq_tracker, check_gtk_abuse, check_port_stealing,
    check_gateway_bounce, check_broadcast_reflection, check_mac_spoofing,
    check_sn_continuity, check_sn_gap_pattern, check_sn_monotonicity,
)
from detection.anomaly import (  # noqa: F401
    check_evil_twin, check_karma_attack, check_signal_anomaly,
    check_beacon_timing_anomaly, check_duration_nav_anomaly,
    compute_beacon_interval_stats,
    record_near_miss, check_slow_burn,
    flag_suspicion, get_suspicion_bonus,
    record_detection_hit, check_cross_detection,
)

# utils
from utils.distance import calculate_distance, estimate_distance_ft  # noqa: F401


# ═══════════════════════════════════════════════════════════════════
#  Re-exports from analysis sub-modules
# ═══════════════════════════════════════════════════════════════════

from analysis.channels import (  # noqa: F401
    CHANNELS_6GHZ, CHANNELS_5GHZ, CHANNELS_2G, ALL_CHANNELS,
    get_discovery_channels, FREQ_MAP_2G, get_frequency_from_channel,
)
from analysis.serialization import (  # noqa: F401
    _classify_cached, serialize_device,
    _check_credential_leaked, _get_signal_tracks,
    normalize_oui_prefix,
)
from analysis.entropy import calculate_entropy  # noqa: F401
from analysis.fingerprint import extract_mac_fingerprint, cluster_mac  # noqa: F401
from analysis.timing import analyze_timing  # noqa: F401
from analysis.mac_utils import (  # noqa: F401
    is_mac_randomized, _la_bit_variant, is_authorized_or_mesh_sibling,
)
from analysis.vendor_clusters import get_vendor_cluster_info  # noqa: F401
from analysis.learning import (  # noqa: F401
    start_learning_mode, learn_device, finish_learning, is_learned_device,
)
from analysis.clock_skew import (  # noqa: F401
    record_tsf, compute_clock_skew, compare_clock_skew,
)
