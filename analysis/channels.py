"""Channel tables and frequency mapping."""
from __future__ import annotations
from typing import List


# ═══════════════════════════════════════════════════════════════════
#  Channel Tables
# ═══════════════════════════════════════════════════════════════════

CHANNELS_6GHZ = [
    # UNII-5: 1-93 (step 4)
    1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 65, 69, 73, 77, 81, 85, 89, 93,
    # UNII-6: 97-113 (step 4)
    97, 101, 105, 109, 113,
    # UNII-7: 117-149 (step 4)
    117, 121, 125, 129, 133, 137, 141, 145, 149,
    # UNII-8: 153-233 (step 4)
    153, 157, 161, 165, 169, 173, 177, 181, 185, 189, 193, 197,
    201, 205, 209, 213, 217, 221, 225, 229, 233,
]

CHANNELS_5GHZ = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]

CHANNELS_2G = list(range(1, 14))

ALL_CHANNELS = CHANNELS_2G + CHANNELS_5GHZ + CHANNELS_6GHZ


def get_discovery_channels(band: str = "all") -> List[int]:
    """Return channel list for a discovery sweep."""
    if band == "6ghz":
        return CHANNELS_6GHZ
    elif band == "5ghz":
        return CHANNELS_5GHZ
    elif band == "2ghz":
        return CHANNELS_2G
    return ALL_CHANNELS


# ═══════════════════════════════════════════════════════════════════
#  Frequency Mapping
# ═══════════════════════════════════════════════════════════════════

FREQ_MAP_2G = {i: 2407 + i * 5 for i in range(1, 14)}
FREQ_MAP_2G[14] = 2484


def get_frequency_from_channel(ch: int) -> int:
    if ch <= 14:
        return FREQ_MAP_2G.get(ch, 2412)
    elif ch <= 177:
        return 5000 + ch * 5
    else:
        return 5950 + ch * 5
