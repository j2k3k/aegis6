"""
Monitored Network detection rules — Sprint 5

Evaluates devices against operator-defined network definitions.
Fires when BSSIDs, crypto, or channels deviate from expected state.
"""

import logging
from typing import Tuple

from models import DeviceState

logger = logging.getLogger(__name__)


def _eval_unexpected_bssid(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when a BSSID advertises a monitored SSID but isn't in the expected list."""
    if not dev:
        return False, ""
    ssid = getattr(dev, 'last_ssid', '') or ''
    if not ssid:
        return False, ""

    try:
        from monitored_networks import check_bssid
        anomaly = check_bssid(ssid, bssid)
        if anomaly:
            expected = anomaly["expected_bssids"]
            return True, (
                f"BSSID {bssid} advertises monitored SSID '{ssid}' "
                f"but is not in expected list ({len(expected)} known BSSIDs)"
            )
    except (KeyError, IndexError, TypeError) as e:
        logger.debug(f"Unexpected BSSID check error: {e}")

    return False, ""


def _eval_crypto_change(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when a monitored network's encryption changes from expected."""
    if not dev:
        return False, ""
    ssid = getattr(dev, 'last_ssid', '') or ''
    if not ssid:
        return False, ""

    observed_sec = getattr(dev, 'security', 'OPEN')

    try:
        from monitored_networks import check_security
        anomaly = check_security(ssid, bssid, observed_sec)
        if anomaly:
            return True, (
                f"SSID '{ssid}' ({bssid}) crypto changed: "
                f"expected {anomaly['expected_security']}, "
                f"observed {observed_sec}"
            )
    except (KeyError, IndexError, TypeError) as e:
        logger.debug(f"Crypto change check error: {e}")

    return False, ""


def _eval_network_channel_violation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when a monitored SSID appears on an unexpected channel (per network definition)."""
    if not dev:
        return False, ""
    ssid = getattr(dev, 'last_ssid', '') or ''
    if not ssid:
        return False, ""

    ch_hist = getattr(dev, 'channel_history', [])
    if ch_hist:
        current_ch = ch_hist[-1][1]
    elif dev.channels_seen:
        current_ch = list(dev.channels_seen)[-1]
    else:
        return False, ""

    try:
        from monitored_networks import check_channel
        anomaly = check_channel(ssid, current_ch)
        if anomaly:
            expected = anomaly["expected_channels"]
            return True, (
                f"Monitored SSID '{ssid}' on channel {current_ch}, "
                f"expected channels: {expected}"
            )
    except (KeyError, IndexError, TypeError) as e:
        logger.debug(f"Network channel check error: {e}")

    return False, ""
