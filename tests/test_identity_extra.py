"""Additional identity engine tests — covers merging, pruning, de-randomization, asset inventory."""

import time
import pytest
from unittest.mock import patch, MagicMock

from engines.identity import (
    IdentityEngine, IdentityStore, DeviceIdentity,
    hash_ie_order, _gen_identity_id, _compute_fp_hash,
)
from models import MACFingerprint


@pytest.fixture
def engine():
    return IdentityEngine()


@pytest.fixture
def fingerprint():
    return MACFingerprint(
        supported_rates=(2, 4, 11, 22),
        ht_capabilities=b"\x00\x01\x02",
        he_capabilities=None,
    )


# ──────────────────────────────────────────────────────────────────
#  hash_ie_order
# ──────────────────────────────────────────────────────────────────

class TestHashIeOrder:
    def test_empty_returns_empty_string(self):
        assert hash_ie_order([]) == ""

    def test_different_orders_produce_different_hashes(self):
        h1 = hash_ie_order([0, 1, 2])
        h2 = hash_ie_order([2, 1, 0])
        assert h1 != h2

    def test_same_order_produces_same_hash(self):
        h1 = hash_ie_order([0, 45, 127])
        h2 = hash_ie_order([0, 45, 127])
        assert h1 == h2

    def test_hash_is_truncated_to_16_chars(self):
        assert len(hash_ie_order([0, 1, 2])) == 16


# ──────────────────────────────────────────────────────────────────
#  _gen_identity_id
# ──────────────────────────────────────────────────────────────────

class TestGenIdentityId:
    def test_format(self):
        iid = _gen_identity_id()
        assert iid.startswith("p-")
        assert len(iid) == 10  # "p-" + 8 hex chars

    def test_unique(self):
        ids = {_gen_identity_id() for _ in range(100)}
        assert len(ids) == 100


# ──────────────────────────────────────────────────────────────────
#  WPS UUID matching
# ──────────────────────────────────────────────────────────────────

class TestWpsUuidMatching:
    def test_wps_uuid_match_is_highest_confidence(self, engine):
        wps_uuid = bytes.fromhex("1234567890abcdef1234567890abcdef")
        id1 = engine.observe(mac="aa:aa:aa:aa:aa:01", wps_uuid=wps_uuid)
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02", wps_uuid=wps_uuid)
        assert id1.identity_id == id2.identity_id
        # WPS match confidence = 0.7 (highest)
        assert id2.confidence > 0.5


# ──────────────────────────────────────────────────────────────────
#  _match_probe_ie_sequence (MAC de-randomization)
# ──────────────────────────────────────────────────────────────────

class TestProbeIeSequenceMatching:
    def test_exact_ie_sequence_match(self, engine):
        ie_types = [0, 1, 45, 127, 221]
        id1 = engine.observe(mac="aa:aa:aa:aa:aa:01", ie_types=ie_types)
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02", ie_types=ie_types)
        # Same IE order → same identity
        assert id1.identity_id == id2.identity_id

    def test_empty_ie_tuple_no_match(self, engine):
        score, iid = engine._match_probe_ie_sequence(())
        assert score == 0.0
        assert iid is None

    def test_single_ie_below_threshold(self, engine):
        # len < 2 → early return
        score, iid = engine._match_probe_ie_sequence((0,))
        assert score == 0.0


# ──────────────────────────────────────────────────────────────────
#  _match_timing_fingerprint
# ──────────────────────────────────────────────────────────────────

class TestTimingFingerprint:
    def test_zero_interval_returns_none(self, engine):
        assert engine._match_timing_fingerprint(0.0) is None

    def test_negative_interval_returns_none(self, engine):
        assert engine._match_timing_fingerprint(-10.0) is None

    def test_no_history_returns_none(self, engine):
        # No identities with timing data
        assert engine._match_timing_fingerprint(100.0) is None


# ──────────────────────────────────────────────────────────────────
#  _match_ie_correlation (Jaccard similarity)
# ──────────────────────────────────────────────────────────────────

class TestIeCorrelation:
    def test_empty_returns_none(self, engine):
        assert engine._match_ie_correlation(()) is None

    def test_single_ie_returns_none(self, engine):
        assert engine._match_ie_correlation((0,)) is None

    def test_same_ie_set_matches(self, engine):
        # Different order, same set
        engine.observe(mac="aa:aa:aa:aa:aa:01", ie_types=[0, 1, 45])
        # Different order but same set
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02", ie_types=[45, 1, 0])
        # Should merge via IE correlation
        # (Note: same set_hash is one path; IE order hash on same tuple is another)
        assert len(engine._identities) == 1 or id2.confidence > 0.1


# ──────────────────────────────────────────────────────────────────
#  merge_identities
# ──────────────────────────────────────────────────────────────────

class TestMergeIdentities:
    def test_merge_combines_known_macs(self, engine):
        id1 = engine.observe(mac="aa:aa:aa:aa:aa:01", rssi=-50)
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02", rssi=-60)
        merged = engine.merge_identities(id1.identity_id, id2.identity_id)
        assert merged is not None
        assert "aa:aa:aa:aa:aa:01" in merged.known_macs
        assert "bb:bb:bb:bb:bb:02" in merged.known_macs

    def test_merge_updates_mac_to_id_mapping(self, engine):
        id1 = engine.observe(mac="aa:aa:aa:aa:aa:01")
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02")
        engine.merge_identities(id1.identity_id, id2.identity_id)
        # Both MACs should now map to id1
        assert engine.get_identity("bb:bb:bb:bb:bb:02").identity_id == id1.identity_id

    def test_merge_nonexistent_returns_none(self, engine):
        assert engine.merge_identities("p-nope1", "p-nope2") is None

    def test_merge_preserves_highest_confidence(self, engine):
        id1 = engine.observe(mac="aa:aa:aa:aa:aa:01")
        id1.confidence = 0.3
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02")
        id2.confidence = 0.8
        merged = engine.merge_identities(id1.identity_id, id2.identity_id)
        assert merged.confidence == 0.8

    def test_merge_updates_first_last_seen(self, engine):
        id1 = engine.observe(mac="aa:aa:aa:aa:aa:01", timestamp=100.0)
        id2 = engine.observe(mac="bb:bb:bb:bb:bb:02", timestamp=200.0)
        merged = engine.merge_identities(id1.identity_id, id2.identity_id)
        assert merged.first_seen == 100.0
        assert merged.last_seen == 200.0


# ──────────────────────────────────────────────────────────────────
#  set_authorization
# ──────────────────────────────────────────────────────────────────

class TestSetAuthorization:
    def test_valid_statuses(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        for status in ("authorized", "unknown", "threat", "watch", "pending-review", "rogue", "retired"):
            engine.set_authorization(ident.identity_id, status)
            assert engine.get_identity_by_id(ident.identity_id).authorization == status

    def test_invalid_status_raises(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        with pytest.raises(ValueError):
            engine.set_authorization(ident.identity_id, "totally_invalid")

    def test_unknown_identity_silent_noop(self, engine):
        # Should not raise
        engine.set_authorization("p-nonexistent", "authorized")


# ──────────────────────────────────────────────────────────────────
#  add_tag / remove_tag / set_notes
# ──────────────────────────────────────────────────────────────────

class TestTagsAndNotes:
    def test_add_tag(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        engine.add_tag(ident.identity_id, "suspicious")
        assert "suspicious" in engine.get_identity_by_id(ident.identity_id).tags

    def test_remove_tag(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        engine.add_tag(ident.identity_id, "test_tag")
        engine.remove_tag(ident.identity_id, "test_tag")
        assert "test_tag" not in engine.get_identity_by_id(ident.identity_id).tags

    def test_set_notes_truncates_to_2000(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        long_notes = "x" * 3000
        engine.set_notes(ident.identity_id, long_notes)
        assert len(engine.get_identity_by_id(ident.identity_id).notes) == 2000

    def test_unknown_identity_noop(self, engine):
        engine.add_tag("p-nonexistent", "tag")
        engine.remove_tag("p-nonexistent", "tag")
        engine.set_notes("p-nonexistent", "notes")


# ──────────────────────────────────────────────────────────────────
#  get_asset_inventory / to_dict
# ──────────────────────────────────────────────────────────────────

class TestAssetInventory:
    def test_empty_engine_returns_empty_list(self, engine):
        assert engine.get_asset_inventory() == []

    def test_inventory_contains_all_identities(self, engine):
        engine.observe(mac="aa:aa:aa:aa:aa:01")
        engine.observe(mac="bb:bb:bb:bb:bb:02")
        inv = engine.get_asset_inventory()
        assert len(inv) == 2
        assert all("identity_id" in r for r in inv)
        assert all("confidence" in r for r in inv)

    def test_inventory_has_age_and_idle(self, engine):
        now = time.time()
        engine.observe(mac="aa:aa:aa:aa:aa:01", timestamp=now - 3600)
        inv = engine.get_asset_inventory()
        assert inv[0]["age_hours"] >= 0.9

    def test_to_dict_structure(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        d = engine.to_dict(ident)
        assert d["identity_id"] == ident.identity_id
        assert "primary_mac" in d
        assert "confidence" in d


# ──────────────────────────────────────────────────────────────────
#  prune
# ──────────────────────────────────────────────────────────────────

class TestPrune:
    def test_prune_removes_stale(self, engine):
        now = time.time()
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", timestamp=now - 100000)
        engine.prune(max_age=86400)  # 24h default
        assert engine.get_identity("aa:aa:aa:aa:aa:01") is None

    def test_prune_keeps_recent(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", timestamp=time.time())
        engine.prune(max_age=86400)
        assert engine.get_identity("aa:aa:aa:aa:aa:01") is not None

    def test_prune_empty_engine(self, engine):
        engine.prune()  # should not raise

    def test_prune_removes_all_index_entries(self, engine):
        now = time.time()
        wps_uuid = bytes.fromhex("0" * 32)
        ident = engine.observe(
            mac="aa:aa:aa:aa:aa:01", ie_types=[0, 1, 2],
            wps_uuid=wps_uuid, timestamp=now - 100000,
        )
        # Before prune — indexes populated
        assert wps_uuid in engine._uuid_to_id
        engine.prune(max_age=86400)
        # After prune — all indexes cleaned
        assert wps_uuid not in engine._uuid_to_id


# ──────────────────────────────────────────────────────────────────
#  load_from_store
# ──────────────────────────────────────────────────────────────────

class TestLoadFromStore:
    def test_load_empty(self, engine):
        engine.load_from_store({})
        assert len(engine.get_all_identities()) == 0

    def test_load_populates_indexes(self, engine):
        ident = DeviceIdentity(
            identity_id="p-loaded",
            primary_mac="aa:aa:aa:aa:aa:01",
            known_macs={"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"},
            fingerprint_hash=12345,
            ie_order_hash="abc",
            wps_uuid=bytes.fromhex("0" * 32),
            first_seen=100.0, last_seen=200.0,
        )
        engine.load_from_store({"p-loaded": ident})
        # Both MACs → mapped
        assert engine.get_identity("aa:aa:aa:aa:aa:01").identity_id == "p-loaded"
        assert engine.get_identity("aa:aa:aa:aa:aa:02").identity_id == "p-loaded"
        assert engine._fp_hash_to_id[12345] == "p-loaded"


# ──────────────────────────────────────────────────────────────────
#  IdentityStore
# ──────────────────────────────────────────────────────────────────

class TestIdentityStore:
    def test_save_identity_enqueues_write(self):
        store = IdentityStore()
        ident = DeviceIdentity(
            identity_id="p-test",
            primary_mac="aa:bb:cc:dd:ee:ff",
            known_macs={"aa:bb:cc:dd:ee:ff"},
            first_seen=100.0, last_seen=200.0,
        )
        with patch("state.state") as mock_state:
            mock_state.write_queue = MagicMock()
            store.save_identity(ident)
            mock_state.write_queue.put.assert_called_once()
            # Verify the payload shape
            args = mock_state.write_queue.put.call_args[0][0]
            assert args[0] == "identity_save"
            assert args[1]["identity_id"] == "p-test"

    def test_save_all_iterates_engine(self):
        store = IdentityStore()
        engine = IdentityEngine()
        engine.observe(mac="aa:aa:aa:aa:aa:01")
        engine.observe(mac="bb:bb:bb:bb:bb:02")
        with patch("state.state") as mock_state:
            mock_state.write_queue = MagicMock()
            store.save_all(engine)
            assert mock_state.write_queue.put.call_count == 2

    def test_delete_identity_enqueues_write(self):
        store = IdentityStore()
        with patch("state.state") as mock_state:
            mock_state.write_queue = MagicMock()
            store.delete_identity("p-gone")
            mock_state.write_queue.put.assert_called_once()


# ──────────────────────────────────────────────────────────────────
#  _update_identity (primary_mac drift after 5 observations)
# ──────────────────────────────────────────────────────────────────

class TestUpdateIdentity:
    def test_primary_mac_updates_after_5_observations(self, engine):
        # First obs uses mac1
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        # 5 more observations via a merged MAC (triggers >5 count check)
        # Use IE types to force merge
        ie_types = [0, 1, 45]
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", ie_types=ie_types)
        for _ in range(5):
            ident = engine.observe(mac="bb:bb:bb:bb:bb:02", ie_types=ie_types)
        # After 6+ observations, primary_mac should have moved to bb:bb
        assert ident.primary_mac == "bb:bb:bb:bb:bb:02"

    def test_observation_count_increments(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        for _ in range(4):
            ident = engine.observe(mac="aa:aa:aa:aa:aa:01")
        assert ident.observation_count == 5

    def test_probe_cadence_ema_computed(self, engine):
        # Two observations 100ms apart
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", timestamp=100.0)
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", timestamp=100.1)
        # 0.1 sec = 100 ms
        assert ident.probe_cadence_ms is not None
        assert 50 < ident.probe_cadence_ms < 150

    def test_ie_sequences_capped_at_100(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", ie_types=[0])
        for i in range(150):
            ident = engine.observe(mac="aa:aa:aa:aa:aa:01", ie_types=[i % 10])
        assert len(ident.probe_ie_sequences) <= 100

    def test_inter_probe_intervals_capped_at_100(self, engine):
        ident = engine.observe(mac="aa:aa:aa:aa:aa:01", inter_probe_ms=100.0)
        for i in range(150):
            ident = engine.observe(mac="aa:aa:aa:aa:aa:01", inter_probe_ms=100.0 + i)
        assert len(ident.inter_probe_intervals_ms) <= 100


# ──────────────────────────────────────────────────────────────────
#  get_identity / get_all_identities / get_identity_by_id
# ──────────────────────────────────────────────────────────────────

class TestGetters:
    def test_get_identity_is_case_insensitive(self, engine):
        ident = engine.observe(mac="AA:BB:CC:DD:EE:01")
        # Stored as lowercase
        assert engine.get_identity("aa:bb:cc:dd:ee:01") is not None

    def test_get_identity_unknown_returns_none(self, engine):
        assert engine.get_identity("no:such:mac:00:00:00") is None

    def test_get_all_identities(self, engine):
        engine.observe(mac="aa:aa:aa:aa:aa:01")
        engine.observe(mac="bb:bb:bb:bb:bb:02")
        all_idents = engine.get_all_identities()
        assert len(all_idents) == 2

    def test_get_identity_by_id_unknown(self, engine):
        assert engine.get_identity_by_id("p-nope") is None
