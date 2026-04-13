"""Property-based tests using Hypothesis.

These tests verify *invariants* over generated input rather than asserting
specific output values. They catch edge cases (overflow, empty input, malformed
strings, boundary numerics) that hand-written tests miss.

Targets chosen for highest leverage:
  1. classify_device — must always return a complete dict (key shape contract)
  2. is_randomized_mac — must be deterministic + bit-1 specific
  3. estimate_distance_ft / calculate_distance — math must be monotonic
  4. _clamp_int — output must always be in range
  5. _valid_mac / _valid_ssid — validators must never raise
  6. normalize_oui_prefix — output shape contract
"""

import math
import pytest
import string
from hypothesis import given, strategies as st, settings, assume, HealthCheck

from device_classifier import (
    classify_by_name, is_randomized_mac, DEVICE_CLASSES, DEVICE_SUBTYPES,
)

# Pre-import everything we'll touch so first-call import time doesn't blow
# Hypothesis's per-example deadline (default 200ms).
from analysis.serialization import normalize_oui_prefix
from utils.distance import estimate_distance_ft, calculate_distance
from web.validators import _clamp_int, _valid_mac, _valid_ssid
from engines.threshold_resolver import classify_density


# ──────────────────────────────────────────────────────────────────
#  MAC strategies
# ──────────────────────────────────────────────────────────────────

@st.composite
def mac_addresses(draw):
    """Generate well-formed MAC addresses (any case)."""
    octets = draw(st.lists(
        st.integers(min_value=0, max_value=255), min_size=6, max_size=6,
    ))
    sep = draw(st.sampled_from([":", "-"]))
    case = draw(st.sampled_from(["upper", "lower", "mixed"]))
    fmt = sep.join(f"{o:02X}" for o in octets)
    if case == "lower":
        return fmt.lower()
    if case == "mixed":
        return "".join(c.lower() if i % 2 else c for i, c in enumerate(fmt))
    return fmt


# ──────────────────────────────────────────────────────────────────
#  is_randomized_mac
# ──────────────────────────────────────────────────────────────────

class TestIsRandomizedMacProperties:
    @given(mac=mac_addresses())
    def test_never_raises(self, mac):
        """is_randomized_mac never raises on a well-formed MAC."""
        result = is_randomized_mac(mac)
        assert isinstance(result, bool)

    @given(garbage=st.text(min_size=0, max_size=100))
    def test_garbage_input_returns_bool(self, garbage):
        """Even malformed input returns False, not exception."""
        result = is_randomized_mac(garbage)
        assert isinstance(result, bool)

    @given(first_octet=st.integers(min_value=0, max_value=255))
    def test_bit_1_is_randomization_flag(self, first_octet):
        """The U/L bit (bit 1 of first octet) determines randomization."""
        mac = f"{first_octet:02x}:00:00:00:00:00"
        expected_randomized = bool(first_octet & 0x02)
        assert is_randomized_mac(mac) == expected_randomized

    @given(garbage=st.text(min_size=0, max_size=2))
    def test_short_input_false(self, garbage):
        """Input < 2 chars returns False."""
        if len(garbage) < 2:
            assert is_randomized_mac(garbage) is False

    def test_empty_returns_false(self):
        assert is_randomized_mac("") is False
        assert is_randomized_mac(None) is False  # type: ignore[arg-type]


# ──────────────────────────────────────────────────────────────────
#  classify_by_name
# ──────────────────────────────────────────────────────────────────

class TestClassifyByNameProperties:
    @given(name=st.text(min_size=0, max_size=200))
    def test_always_returns_dict_with_required_keys(self, name):
        """classify_by_name always returns the contract dict."""
        result = classify_by_name(name)
        assert isinstance(result, dict)
        assert "subtype" in result
        assert "subtype_label" in result
        assert "class_hint" in result

    @given(name=st.text(min_size=0, max_size=200))
    def test_subtype_label_is_string(self, name):
        result = classify_by_name(name)
        assert isinstance(result["subtype_label"], str)

    @given(name=st.text(min_size=0, max_size=200))
    def test_subtype_in_known_set_or_none(self, name):
        result = classify_by_name(name)
        assert result["subtype"] is None or result["subtype"] in DEVICE_SUBTYPES

    def test_empty_name_returns_empty_classification(self):
        result = classify_by_name("")
        assert result["subtype"] is None
        assert result["subtype_label"] == ""

    @given(noise=st.text(alphabet=string.ascii_letters + " ", min_size=1, max_size=10))
    def test_random_noise_no_match(self, noise):
        """Pure random text without keywords returns no subtype."""
        # We can't guarantee no keywords match, so just check the contract
        result = classify_by_name(noise)
        assert isinstance(result, dict)


# ──────────────────────────────────────────────────────────────────
#  Distance math (FSPL)
# ──────────────────────────────────────────────────────────────────

class TestDistanceMathProperties:
    @given(rssi=st.integers(min_value=-110, max_value=-30))
    def test_estimate_distance_ft_returns_positive(self, rssi):
        """Valid RSSI always yields a positive distance."""
        from utils.distance import estimate_distance_ft
        d = estimate_distance_ft(rssi)
        assert d is not None
        assert d > 0

    @given(rssi1=st.integers(min_value=-100, max_value=-50),
           offset=st.integers(min_value=1, max_value=30))
    def test_distance_monotonic_in_signal_strength(self, rssi1, offset):
        """Weaker signal → greater distance (FSPL is monotonic).

        Note: tiny RSSI deltas can produce identical distances after rounding,
        so we assert non-decreasing rather than strictly greater.
        """
        from utils.distance import estimate_distance_ft
        rssi2 = rssi1 - offset  # weaker
        d1 = estimate_distance_ft(rssi1)
        d2 = estimate_distance_ft(rssi2)
        assert d1 is not None and d2 is not None
        assert d2 >= d1  # weaker signal → at least as far

    def test_none_rssi_returns_none(self):
        from utils.distance import estimate_distance_ft
        assert estimate_distance_ft(None) is None  # type: ignore[arg-type]

    @given(rssi=st.integers(min_value=-110, max_value=-30),
           freq=st.sampled_from([2412, 2437, 2462, 5180, 5825, 5955, 7115]))
    def test_calculate_distance_returns_float(self, rssi, freq):
        from utils.distance import calculate_distance
        d = calculate_distance(rssi, freq, antenna_gain=5.0)
        assert isinstance(d, float)
        assert d >= 0

    @given(rssi=st.integers(min_value=0, max_value=50))
    def test_positive_or_zero_rssi_returns_zero(self, rssi):
        """Non-negative RSSI is invalid → 0."""
        from utils.distance import calculate_distance
        assert calculate_distance(rssi, 2437, antenna_gain=5.0) == 0.0

    @given(freq=st.integers(min_value=-10, max_value=0))
    def test_invalid_freq_returns_zero(self, freq):
        from utils.distance import calculate_distance
        assert calculate_distance(-60, freq, antenna_gain=5.0) == 0.0


# ──────────────────────────────────────────────────────────────────
#  _clamp_int validator
# ──────────────────────────────────────────────────────────────────

class TestClampIntProperties:
    @given(
        val=st.integers(),
        lo=st.integers(min_value=-10000, max_value=10000),
        hi=st.integers(min_value=-10000, max_value=10000),
    )
    def test_output_in_bounds(self, val, lo, hi):
        """clamped output is always in [lo, hi]."""
        from web.validators import _clamp_int
        assume(lo <= hi)
        result = _clamp_int(val, lo, hi, default=lo)
        assert lo <= result <= hi

    @given(val=st.integers(min_value=-1000, max_value=1000))
    def test_value_in_range_unchanged(self, val):
        """Values within range pass through unchanged."""
        from web.validators import _clamp_int
        assert _clamp_int(val, -2000, 2000, default=0) == val

    @given(garbage=st.one_of(st.text(min_size=0, max_size=20), st.none()))
    def test_garbage_returns_default(self, garbage):
        """Non-numeric input returns default."""
        from web.validators import _clamp_int
        # Skip strings that happen to be numeric (int or float parseable)
        try:
            float(garbage)  # type: ignore[arg-type]
            assume(False)
        except (TypeError, ValueError):
            pass
        result = _clamp_int(garbage, 0, 100, default=42)
        assert result == 42

    @given(
        val=st.integers(),
        bound=st.integers(min_value=-1000, max_value=1000),
    )
    def test_lo_equals_hi_pins_to_value(self, val, bound):
        """When lo == hi, output is always that value."""
        from web.validators import _clamp_int
        assert _clamp_int(val, bound, bound, default=0) == bound


# ──────────────────────────────────────────────────────────────────
#  MAC validator
# ──────────────────────────────────────────────────────────────────

class TestValidMacProperties:
    @given(mac=mac_addresses())
    def test_well_formed_mac_validates(self, mac):
        from web.validators import _valid_mac
        # Validator may be case-sensitive — only test colon-separated upper
        canonical = mac.upper().replace("-", ":")
        assert _valid_mac(canonical) is True

    @given(garbage=st.text(min_size=0, max_size=100))
    def test_validator_never_raises(self, garbage):
        from web.validators import _valid_mac
        result = _valid_mac(garbage)
        assert isinstance(result, bool)


# ──────────────────────────────────────────────────────────────────
#  SSID validator
# ──────────────────────────────────────────────────────────────────

class TestValidSsidProperties:
    @given(ssid=st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126,
                                blacklist_characters="\x7f"),
        min_size=1, max_size=32,
    ))
    def test_printable_short_ssid_valid(self, ssid):
        from web.validators import _valid_ssid
        # Must be ≤ 32 bytes when UTF-8 encoded
        assume(len(ssid.encode("utf-8")) <= 32)
        assert _valid_ssid(ssid) is True

    @given(ssid=st.text(min_size=33, max_size=200))
    def test_long_ssid_invalid(self, ssid):
        """SSIDs over 32 bytes are rejected."""
        from web.validators import _valid_ssid
        if len(ssid.encode("utf-8")) > 32:
            assert _valid_ssid(ssid) is False

    def test_empty_ssid_invalid(self):
        from web.validators import _valid_ssid
        assert _valid_ssid("") is False

    @given(control_char=st.integers(min_value=0, max_value=31))
    def test_control_chars_rejected(self, control_char):
        from web.validators import _valid_ssid
        bad = "Hello" + chr(control_char) + "World"
        assert _valid_ssid(bad) is False

    def test_del_char_rejected(self):
        from web.validators import _valid_ssid
        assert _valid_ssid("Hello\x7fWorld") is False

    @given(garbage=st.one_of(st.none(), st.integers(), st.lists(st.integers())))
    def test_non_string_invalid(self, garbage):
        from web.validators import _valid_ssid
        result = _valid_ssid(garbage)  # type: ignore[arg-type]
        assert result is False


# ──────────────────────────────────────────────────────────────────
#  normalize_oui_prefix
# ──────────────────────────────────────────────────────────────────

class TestNormalizeOuiPrefixProperties:
    @given(mac=mac_addresses())
    def test_output_is_6_uppercase_hex(self, mac):
        from analysis.serialization import normalize_oui_prefix
        result = normalize_oui_prefix(mac)
        assert len(result) == 6
        # all hex chars; uppercase letters only (no lowercase)
        assert all(c in "0123456789ABCDEF" for c in result)

    @given(mac=mac_addresses())
    def test_idempotent(self, mac):
        """Normalizing twice yields the same result."""
        from analysis.serialization import normalize_oui_prefix
        once = normalize_oui_prefix(mac)
        twice = normalize_oui_prefix(once + ":00:00:00")  # rebuild then re-normalize
        assert once == twice


# ──────────────────────────────────────────────────────────────────
#  classify_density
# ──────────────────────────────────────────────────────────────────

class TestClassifyDensityProperties:
    @given(ap_count=st.integers(min_value=0, max_value=10000))
    def test_returns_label_and_multiplier(self, ap_count):
        from engines.threshold_resolver import classify_density
        label, mult = classify_density(ap_count)
        assert isinstance(label, str)
        assert isinstance(mult, float)
        assert mult > 0

    @given(c1=st.integers(min_value=0, max_value=1000),
           c2=st.integers(min_value=0, max_value=1000))
    def test_density_multiplier_monotonic_or_equal(self, c1, c2):
        """More APs → equal or greater density multiplier."""
        from engines.threshold_resolver import classify_density
        if c1 < c2:
            _, mult1 = classify_density(c1)
            _, mult2 = classify_density(c2)
            assert mult2 >= mult1  # density bands are monotonic
