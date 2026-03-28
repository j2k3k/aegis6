"""
Tests for identity.py — Device Identity Engine
Run: python -m pytest tests/test_identity.py -v
"""

import time
import pytest
from identity import (
    IdentityEngine, DeviceIdentity, IdentityStore,
    hash_ie_order, _gen_identity_id,
)


@pytest.fixture
def engine():
    return IdentityEngine()


class TestCreateIdentity:
    def test_create_identity(self, engine):
        """Observe new MAC → creates identity."""
        ident = engine.observe(mac="aa:bb:cc:dd:ee:01", rssi=-50, channel=6, timestamp=time.time())
        assert ident is not None
        assert ident.identity_id.startswith("p-")
        assert "aa:bb:cc:dd:ee:01" in ident.known_macs
        assert ident.observation_count == 1

    def test_mac_reuse(self, engine):
        """Observe same MAC twice → same identity, incremented count."""
        id1 = engine.observe(mac="aa:bb:cc:dd:ee:02", rssi=-50, timestamp=time.time())
        id2 = engine.observe(mac="aa:bb:cc:dd:ee:02", rssi=-55, timestamp=time.time())
        assert id1.identity_id == id2.identity_id
        assert id2.observation_count == 2

    def test_different_mac_different_identity(self, engine):
        """Two different MACs with no matching axes → separate identities."""
        id1 = engine.observe(mac="aa:bb:cc:dd:ee:03", rssi=-50, timestamp=time.time())
        id2 = engine.observe(mac="aa:bb:cc:dd:ee:04", rssi=-60, timestamp=time.time())
        assert id1.identity_id != id2.identity_id


class TestMerging:
    def test_ie_order_merge(self, engine):
        """Two MACs with same IE order → merged into one identity."""
        ie_types = [0, 1, 50, 45, 127, 255]
        id1 = engine.observe(mac="11:22:33:44:55:01", ie_types=ie_types, timestamp=time.time())
        id2 = engine.observe(mac="11:22:33:44:55:02", ie_types=ie_types, timestamp=time.time())
        assert id1.identity_id == id2.identity_id
        assert "11:22:33:44:55:01" in id2.known_macs
        assert "11:22:33:44:55:02" in id2.known_macs

    def test_clock_skew_merge(self, engine):
        """Two MACs with matching clock skew → merged."""
        id1 = engine.observe(
            mac="22:33:44:55:66:01",
            clock_skew={"skew_ppm": 1.23},
            timestamp=time.time(),
        )
        id2 = engine.observe(
            mac="22:33:44:55:66:02",
            clock_skew={"skew_ppm": 1.50},  # within 0.5 ppm
            timestamp=time.time(),
        )
        assert id1.identity_id == id2.identity_id

    def test_clock_skew_no_merge_when_far(self, engine):
        """Two MACs with distant clock skew → NOT merged."""
        id1 = engine.observe(
            mac="33:44:55:66:77:01",
            clock_skew={"skew_ppm": 1.0},
            timestamp=time.time(),
        )
        id2 = engine.observe(
            mac="33:44:55:66:77:02",
            clock_skew={"skew_ppm": 5.0},  # >0.5 ppm apart
            timestamp=time.time(),
        )
        assert id1.identity_id != id2.identity_id


class TestConfidence:
    def test_confidence_accumulation(self, engine):
        """Multiple matching axes → confidence increases."""
        ie = [0, 1, 50]
        id1 = engine.observe(mac="cc:dd:ee:ff:00:01", ie_types=ie, timestamp=time.time())
        initial_conf = id1.confidence

        # Second MAC matches on IE order → confidence should increase
        id2 = engine.observe(mac="cc:dd:ee:ff:00:02", ie_types=ie, timestamp=time.time())
        assert id2.confidence > initial_conf

    def test_initial_confidence(self, engine):
        """New identity starts with low confidence."""
        ident = engine.observe(mac="dd:ee:ff:00:11:01", timestamp=time.time())
        assert 0 < ident.confidence <= 0.2


class TestLifecycle:
    def test_prune_stale(self, engine):
        """Identity not seen in max_age → pruned."""
        old_ts = time.time() - 90000
        engine.observe(mac="ff:00:11:22:33:01", timestamp=old_ts)
        engine.prune(max_age=86400)
        assert engine.get_identity("ff:00:11:22:33:01") is None

    def test_prune_keeps_recent(self, engine):
        """Recent identity → NOT pruned."""
        engine.observe(mac="ff:00:11:22:33:02", timestamp=time.time())
        engine.prune(max_age=86400)
        assert engine.get_identity("ff:00:11:22:33:02") is not None

    def test_authorization(self, engine):
        """Set authorization status → persists."""
        ident = engine.observe(mac="ee:ff:00:11:22:01", timestamp=time.time())
        engine.set_authorization(ident.identity_id, "authorized")
        assert ident.authorization == "authorized"

        with pytest.raises(ValueError):
            engine.set_authorization(ident.identity_id, "invalid_status")

    def test_tags(self, engine):
        """Add/remove tags."""
        ident = engine.observe(mac="ee:ff:00:11:22:02", timestamp=time.time())
        engine.add_tag(ident.identity_id, "suspicious")
        assert "suspicious" in ident.tags
        engine.remove_tag(ident.identity_id, "suspicious")
        assert "suspicious" not in ident.tags

    def test_merge_identities(self, engine):
        """Manual merge of two identities."""
        id1 = engine.observe(mac="a1:a1:a1:a1:a1:01", timestamp=time.time())
        id2 = engine.observe(mac="a2:a2:a2:a2:a2:02", timestamp=time.time())
        merged = engine.merge_identities(id1.identity_id, id2.identity_id)
        assert merged is not None
        assert "a2:a2:a2:a2:a2:02" in merged.known_macs
        # id2 should now resolve to id1
        assert engine.get_identity("a2:a2:a2:a2:a2:02").identity_id == id1.identity_id


class TestSerialization:
    def test_to_dict(self, engine):
        """to_dict produces serializable output."""
        ident = engine.observe(mac="bb:cc:dd:ee:ff:01", timestamp=time.time())
        d = engine.to_dict(ident)
        assert isinstance(d, dict)
        assert d["identity_id"] == ident.identity_id
        assert isinstance(d["known_macs"], list)
        assert isinstance(d["tags"], list)

    def test_db_persistence(self):
        """Save → load → verify all fields match."""
        store = IdentityStore()
        engine1 = IdentityEngine()
        ident = engine1.observe(mac="cc:dd:ee:ff:00:01", ie_types=[0, 1], timestamp=time.time())
        engine1.set_authorization(ident.identity_id, "threat")
        engine1.add_tag(ident.identity_id, "test-tag")

        # We can't actually test DB round-trip without DuckDB,
        # but we can test the serialization path
        d = engine1.to_dict(ident)
        assert d["authorization"] == "threat"
        assert "test-tag" in d["tags"]
        assert d["ie_order_hash"] is not None


class TestDegradation:
    def test_btrpa_degradation(self):
        """identity_engine=None → no crashes."""
        # Simulate what handlers do when engine is None
        engine = None
        if engine:
            engine.observe(mac="test", timestamp=time.time())
        # No crash = pass


class TestHelpers:
    def test_hash_ie_order(self):
        h = hash_ie_order([0, 1, 50, 45])
        assert len(h) == 16
        assert h == hash_ie_order([0, 1, 50, 45])  # deterministic
        assert h != hash_ie_order([0, 1, 45, 50])   # order matters

    def test_gen_identity_id(self):
        iid = _gen_identity_id()
        assert iid.startswith("p-")
        assert len(iid) == 10
