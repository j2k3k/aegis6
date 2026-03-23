"""Tests for AttackChainEngine — multi-stage attack detection."""
import time
import pytest
from attack_chains import (
    AttackChainEngine, ChainEvent, EventType, AttackTemplate,
    EVIL_TWIN_SETUP, PMKID_SWEEP, CRYPTO_DOWNGRADE, KROOK_EXPLOIT,
    KARMA_DEPLOY, DEFAULT_TEMPLATES, _TemplateStep,
)


class TestEventPush:
    """Test basic event recording."""

    def test_push_event_returns_list(self):
        engine = AttackChainEngine()
        result = engine.push_event(ChainEvent(
            event_type=EventType.DEAUTH_SINGLE,
            timestamp=time.time(),
            mac="AA:BB:CC:DD:EE:FF"))
        assert isinstance(result, list)
        # Single deauth doesn't complete any chain
        assert len(result) == 0

    def test_events_stored_by_mac(self):
        engine = AttackChainEngine()
        evt = ChainEvent(
            event_type=EventType.DEAUTH_SINGLE,
            timestamp=time.time(),
            mac="AA:BB:CC:DD:EE:FF")
        engine.push_event(evt)
        stored = engine._events_by_mac["AA:BB:CC:DD:EE:FF"]
        assert len(stored) == 1
        assert stored[0].event_type == EventType.DEAUTH_SINGLE
        assert stored[0].mac == "AA:BB:CC:DD:EE:FF"

    def test_events_stored_by_bssid(self):
        engine = AttackChainEngine()
        engine.push_event(ChainEvent(
            event_type=EventType.NEW_AP,
            timestamp=time.time(),
            mac="AA:BB:CC:DD:EE:FF",
            bssid="11:22:33:44:55:66"))
        assert len(engine._events_by_bssid["11:22:33:44:55:66"]) == 1


class TestEvilTwinChain:
    """Test evil twin detection chain."""

    def test_evil_twin_completes(self):
        engine = AttackChainEngine()
        t = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"

        # Step 1: Deauth burst
        engine.push_event(ChainEvent(
            event_type=EventType.DEAUTH_BURST,
            timestamp=t,
            mac="ATTACKER", bssid=bssid))

        # Step 2: Matching SSID AP appears
        results = engine.push_event(ChainEvent(
            event_type=EventType.AP_SSID_MATCH,
            timestamp=t + 5,
            mac="ROGUE_AP", bssid="ROGUE_BSSID"))

        # Evil twin has step 3 (CLIENT_ASSOC) as optional, so chain
        # should complete after step 2
        assert len(results) == 1
        assert results[0]["chain_id"] == "EVIL_TWIN_CHAIN"
        assert results[0]["severity"] == "CRITICAL"

    def test_evil_twin_timeout(self):
        engine = AttackChainEngine()
        t = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"

        engine.push_event(ChainEvent(
            event_type=EventType.DEAUTH_BURST,
            timestamp=t,
            mac="ATTACKER", bssid=bssid))

        # Step 2 too late (>30s)
        results = engine.push_event(ChainEvent(
            event_type=EventType.AP_SSID_MATCH,
            timestamp=t + 60,
            mac="ROGUE_AP", bssid="ROGUE_BSSID"))

        assert len(results) == 0


class TestPMKIDSweep:
    """Test PMKID sweep detection."""

    def test_pmkid_sweep_three_attempts(self):
        engine = AttackChainEngine()
        t = time.time()
        mac = "ATTACKER_MAC"

        r1 = engine.push_event(ChainEvent(
            event_type=EventType.EAPOL_1_ONLY, timestamp=t, mac=mac, bssid="AP1"))
        r2 = engine.push_event(ChainEvent(
            event_type=EventType.EAPOL_1_ONLY, timestamp=t + 10, mac=mac, bssid="AP2"))
        r3 = engine.push_event(ChainEvent(
            event_type=EventType.EAPOL_1_ONLY, timestamp=t + 20, mac=mac, bssid="AP3"))

        all_results = r1 + r2 + r3
        pmkid = [r for r in all_results if r["chain_id"] == "PMKID_SWEEP"]
        assert len(pmkid) == 1
        assert pmkid[0]["severity"] == "HIGH"


class TestCryptoDowngrade:
    """Test crypto downgrade chain."""

    def test_crypto_downgrade_disassoc_then_downgrade(self):
        engine = AttackChainEngine()
        t = time.time()
        mac = "VICTIM_MAC"

        engine.push_event(ChainEvent(
            event_type=EventType.DISASSOC, timestamp=t, mac=mac))
        results = engine.push_event(ChainEvent(
            event_type=EventType.SECURITY_DOWNGRADE, timestamp=t + 10, mac=mac))

        # Steps 3+4 are optional, so chain completes
        downgrade = [r for r in results if r["chain_id"] == "CRYPTO_DOWNGRADE_CHAIN"]
        assert len(downgrade) == 1
        assert downgrade[0]["severity"] == "CRITICAL"


class TestKarma:
    """Test KARMA/MANA deploy chain."""

    def test_karma_deploy(self):
        engine = AttackChainEngine()
        t = time.time()
        bssid = "ROGUE_BSSID"

        engine.push_event(ChainEvent(
            event_type=EventType.NEW_AP, timestamp=t, mac="ROGUE", bssid=bssid))
        results = engine.push_event(ChainEvent(
            event_type=EventType.PROBE_RESPONSE_MULTI, timestamp=t + 10,
            mac="ROGUE", bssid=bssid))

        # Step 3 optional
        karma = [r for r in results if r["chain_id"] == "KARMA_MANA_DEPLOY"]
        assert len(karma) == 1


class TestCooldown:
    """Test chain cooldown prevents re-firing."""

    def test_cooldown_prevents_refire(self):
        engine = AttackChainEngine()
        t = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"

        # First fire
        engine.push_event(ChainEvent(
            event_type=EventType.DEAUTH_BURST, timestamp=t, mac="A", bssid=bssid))
        r1 = engine.push_event(ChainEvent(
            event_type=EventType.AP_SSID_MATCH, timestamp=t + 5, mac="B", bssid="C"))
        assert len(r1) == 1

        # Second fire within cooldown (120s default)
        engine.push_event(ChainEvent(
            event_type=EventType.DEAUTH_BURST, timestamp=t + 30, mac="A", bssid=bssid))
        r2 = engine.push_event(ChainEvent(
            event_type=EventType.AP_SSID_MATCH, timestamp=t + 35, mac="B", bssid="C"))
        assert len(r2) == 0


class TestQueryMethods:
    """Test get_recent_chains, get_active_count, get_statistics."""

    def test_get_recent_chains(self):
        engine = AttackChainEngine()
        assert engine.get_recent_chains() == []

    def test_get_active_count(self):
        engine = AttackChainEngine()
        assert engine.get_active_count() == 0

    def test_get_statistics(self):
        engine = AttackChainEngine()
        stats = engine.get_statistics()
        assert stats["templates"] == 5
        assert stats["active_chains"] == 0
        assert stats["completed_total"] == 0

    def test_get_active_chains_method(self):
        """events.py calls engine.get_active_chains() — verify it exists and works."""
        engine = AttackChainEngine()
        result = engine.get_active_chains()
        assert isinstance(result, list)
        assert len(result) == 0  # empty engine has no chains
