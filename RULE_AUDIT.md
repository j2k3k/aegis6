# Aegis-6 Detection Rules Audit

**Date**: 2026-03-31
**Scope**: All 43 rules across 9 eval files + 3 inline handlers
**Focus**: Security theater identification, fact-based threshold validation, false positive risk

---

## Verdict: REQUEST CHANGES

The rule set has a strong foundation — the AirSnitch detection suite, the new confidence-scored evil twin, and the EAPOL/KRACK handler are all well-researched. But there are real problems: several rules are security theater (they look impressive but don't detect real attacks), some thresholds are pulled from thin air, and a few rules will generate so much noise at KERNELCON that operators will learn to ignore them.

---

## CRITICAL ISSUES

### 1. WIFI_PINEAPPLE — OUI detection is trivially bypassed

**File**: `eval_tools.py` `_eval_pineapple()`
**Severity**: 🔴 Security Theater

The Hak5 OUI check (`00:0c:43`, `00:17:7c`) fires immediately on OUI match alone with zero behavioral confirmation. This is the definition of security theater:

- **Any attacker running a Pineapple already knows to `macchanger` the interface.** Hak5's own documentation covers MAC randomization. The MK VII ships with PineAP which supports MAC spoofing natively.
- **False positives**: `00:0c:43` is MediaTek/Ralink — one of the most common chipset OUIs in consumer routers worldwide. At a conference like KERNELCON, you'll flag dozens of legitimate MediaTek devices.
- **The behavioral signals (>10 SSIDs, karma probe responses) are the real detection** — they work regardless of OUI. The OUI match just generates noise that trains operators to dismiss pineapple alerts.

**Recommendation**: Remove the OUI-only fire path. Keep the behavioral detection (SSID pool >10, karma >10 responses) as primary. Demote OUI to a +10 point signal in a scoring model, not a standalone CRITICAL alert.

---

### 2. SIGNAL_ANOMALY — Threshold has no research basis

**File**: `eval_anomaly.py` `_eval_signal_anomaly()`
**Severity**: 🔴 Broken threshold

Variance threshold of 250 dBm² over the last 10 RSSI readings. This is problematic:

- **250 dBm² variance = std dev ~15.8 dBm.** In a conference venue with people moving, body absorption alone causes 10-15 dBm swings. At KERNELCON with people walking between you and APs, this will fire constantly on legitimate APs.
- **The academic literature (Yang et al., TIFS 2012) uses RSSI as a *comparative* signal between two same-SSID BSSIDs**, not as an absolute variance threshold on a single AP. A single AP's RSSI is dominated by multipath and body shadowing — it tells you almost nothing about spoofing.
- **10 samples is too few** — at one beacon per 102.4ms, that's ~1 second of data. RSSI variance over 1 second is mostly RF noise.

**Recommendation**: Either raise the threshold dramatically (>500 dBm², i.e. >22dBm std dev, which is genuinely unusual) and require 30+ samples, OR rewrite to compare RSSI distributions between same-SSID BSSIDs (the actual research-backed approach, which is now partly handled by `_sig_rssi_bimodal` in the new evil twin scorer). Consider disabling this rule entirely at conferences.

---

### 3. KR00K_ATTACK — Detection logic doesn't match the vulnerability

**File**: `handlers/mgmt.py` line 135
**Severity**: 🔴 Security Theater

The detector counts reason-7 disassociation frames (≥3 in 30s) targeting the same client. The problem:

- **Reason code 7 is the most common legitimate deauth reason.** It means "Class 3 frame received from nonassociated STA" — this happens in normal roaming. aireplay-ng uses it as the default, but so does every AP in the world when a client roams away.
- **The actual Kr00k vulnerability (CVE-2019-15126) is about what happens *after* the disassoc** — the Broadcom/Cypress chip transmits buffered frames encrypted with an all-zero TK. You cannot detect this from management frame monitoring alone; you'd need to capture and analyze the data frames that follow the disassoc.
- **3 disassocs in 30s is normal roaming behavior**, especially at a conference with many APs and clients moving between them.
- **CVE-2019-15126 was patched in early 2020.** Nearly all devices in circulation have been patched for 6 years.

**Recommendation**: Either implement actual zero-TK data frame detection (capture data frames immediately post-disassoc and check for all-zero encryption), or demote to INFO severity with a much higher threshold (10+ in 30s, targeting same client from same BSSID). The current implementation will generate CRITICAL alerts from normal roaming at KERNELCON.

---

### 4. KRACK_ATTACK — Detection is sound but severity is wrong

**File**: `handlers/mgmt.py` line 252
**Severity**: 🟡 Needs tuning

The msg3 retransmission detection with replay counter matching is technically correct — this is the canonical KRACK detection method per Cisco's WIDS guidance. However:

- **CVE-2017-13077 has been patched since late 2017.** Every modern OS and supplicant has the fix. Firing CRITICAL in 2026 is misleading.
- **msg3 retransmission is also legitimate.** Per 802.11i, the AP retransmits msg3 if it doesn't receive msg4. On a noisy conference floor, this happens regularly due to frame loss.
- **Threshold of 2 retransmissions in 30s** is too low for a noisy environment.

**Recommendation**: Raise threshold to ≥4 retransmissions with same replay counter, demote to HIGH, and add a note in the alert details that this CVE has been patched since 2017.

---

### 5. COVERT_CHANNEL — Theoretically interesting, practically unfounded

**File**: `eval_anomaly.py` `_eval_covert_channel()`
**Severity**: 🟡 Likely security theater

This rule fires CRITICAL when ≥2 of three signals coincide: beacon timing anomaly, SN gap pattern, or NAV abuse. The research basis is real — CHAOS (NDSS 2025) demonstrated 520 bps covert channels via beacon timing. But:

- **The detection signals aren't calibrated to the actual attack parameters.** Beacon timing modulation in CHAOS uses microsecond-level TSF variations that look statistically similar to normal timing jitter. The `check_beacon_timing_anomaly()` function isn't doing the CHAOS-specific statistical test.
- **SN gap patterns occur legitimately** from power-save mode, A-MPDU aggregation failures, and multipath.
- **NAV abuse (≥5 hits in 60s) has no published detection threshold** — there's no research establishing what "normal" NAV variation looks like vs. covert channel NAV manipulation.
- **Requiring only 2 of 3 indicators** means any combination of common legitimate anomalies triggers a CRITICAL.

**Recommendation**: Demote to HIGH or MEDIUM. This is research-quality detection, not production-ready. At minimum, raise `covert_channel_min_indicators` to 3 (require all indicators present), and add minimum sample count requirements to each sub-signal.

---

### 6. BURST_EXFIL — Threshold is arbitrary and will fire on legitimate traffic

**File**: `eval_anomaly.py` `_eval_burst_exfil()`
**Severity**: 🟡 High false positive risk

5000 KB in 5 seconds = 8 Mbps. This fires on:
- Any file download over WiFi
- Video streaming startup
- iOS/Android backup over WiFi
- Large email attachment download
- Windows Update

**No research establishes 8 Mbps as a meaningful exfiltration threshold.** Real exfiltration research focuses on behavioral patterns (sustained flows to unusual destinations, DNS tunneling, encrypted traffic to new endpoints) — not raw throughput thresholds.

**Recommendation**: Either raise threshold dramatically (50,000 KB / 80 Mbps — genuinely unusual sustained throughput from a single device) or add a behavioral component: burst + new destination + high entropy. A raw throughput threshold alone is not a meaningful exfiltration detector.

---

## SUGGESTIONS

### 7. FLIPPER_WIFI — Good scoring model, but ESP32 OUI overlap is huge

**File**: `eval_tools.py` `_eval_flipper()`
**Category**: False positive risk

The scoring model is solid (requires OUI + behavioral signals ≥40 points). But the 8 ESP32 OUI variants cover every IoT device on Earth — smart bulbs, thermostats, security cameras, ESP-based hobby projects. At KERNELCON (a hacker conference), attendees will have ESP32 dev boards in their pockets.

**Recommendation**: The OUI match alone contributes 0 points (good), but consider adding a dampener: if the device has been stable for >10 minutes with consistent RSSI, subtract points. Attack tools are typically active and transient.

---

### 8. ROGUE_USB_ADAPTER — Good concept, false positive at conferences

**File**: `eval_tools.py` `_eval_rogue_adapter()`
**Category**: Conference tuning needed

RSSI threshold of -50 dBm (very close range) is good. But "Espressif/Realtek OUI + data-only + close range" also describes every attendee's laptop WiFi chipset at a conference. Realtek is the most common USB WiFi chipset family.

**Recommendation**: Add a requirement that the device is NOT an AP (no beacons) and NOT a normal client (no probe requests AND no association). The current "no probes + data-only" check is reasonable but should also verify no association frames were seen.

---

### 9. HIDDEN_SSID — Cluster detection ignores the most common case

**File**: `eval_rogue.py` `_eval_hidden_ssid()`
**Category**: Logic gap

The rule only fires for clusters of 8+ hidden SSIDs from multiple vendors appearing within 60 seconds. This correctly suppresses single-vendor mesh backhaul, but the threshold is so high it will essentially never fire. Most real rogue mesh deployments use 3-5 nodes.

Meanwhile, individual hidden SSIDs (the common case — one attacker AP) are never flagged because the rule requires clusters.

**Recommendation**: Consider a two-tier approach: single hidden SSID from non-authorized device = LOW alert; cluster of 3+ from mixed vendors = MEDIUM. The current threshold of 8 is too high to catch anything.

---

### 10. UNAUTHORIZED — Fires on every new device, provides no actionable info

**File**: `eval_anomaly.py` `_eval_unauthorized_device()`
**Category**: Alert fatigue

At KERNELCON, hundreds of new devices will appear per hour. Each one generates a LOW alert. This isn't detection — it's a device log wearing an alert costume. With `score_points=10`, these accumulate and inflate risk scores for every nearby device.

**Recommendation**: Either disable during conference mode, or convert to a purely informational event that doesn't contribute to risk scoring (`score_points=0`). The authorized device list is the actual security control here — the alert is just noise.

---

### 11. BLE_MAC_RANDOM — Every modern phone triggers this

**File**: `eval_ble.py` `_eval_ble_mac_randomization()`
**Category**: Security theater

Every iOS and Android device manufactured since ~2017 uses BLE MAC randomization. This rule fires on every single phone within BLE range. At KERNELCON, this will be hundreds of alerts.

**Recommendation**: Disable or convert to a counter/metric, not an alert. MAC randomization is the *default* behavior for all modern devices, not an anomaly.

---

### 12. OPEN_NETWORK — Fires on legitimate guest networks and IoT

**File**: `eval_anomaly.py` `_eval_open_network()`
**Category**: Noisy at conferences

Hotels, conference centers, coffee shops — they all run open captive-portal networks. This fires on all of them unless they happen to also broadcast a secured BSSID with the same SSID.

**Recommendation**: Add a dampener: if the open network has been stable for >30 minutes, it's probably infrastructure. Consider only alerting when an open network appears that matches an authorized SSID (the evil twin case) rather than alerting on all open networks.

---

### 13. Rules with `evaluate=None` — Dead rules in the registry

**File**: `rules_engine.py` lines 195-211
**Category**: Code quality

`KRACK_ATTACK`, `KR00K_ATTACK`, and `REASSOC_FLOOD` are registered in DEFAULT_RULES with no `evaluate` function. They're emitted directly from `handlers/mgmt.py` via `enqueue_alert_nowait()`, bypassing the rules engine entirely. This means:
- Rule cooldown doesn't apply (the handlers have their own ad-hoc cooldown)
- Rule enable/disable doesn't work
- Score points are never added
- Alert dedup in the rules engine is skipped

**Recommendation**: Either wire these through the rules engine properly (write eval functions that check the handler's tracking state), or remove them from DEFAULT_RULES to avoid confusion. Currently they exist in two parallel alert paths.

---

## WHAT LOOKS GOOD

- **EVIL_TWIN (new confidence scorer)**: Multi-signal approach with dampeners is exactly what the academic literature recommends. Clock skew (Arackaparambil WiSec 2010), beacon IE structure, SN analysis — all grounded in research. The thresholds (60/40) and weights are reasonable.

- **AirSnitch suite (GTK_ABUSE, PORT_STEALING, BROADCAST_REFLECTION, MAC_SPOOFING)**: These implement the Vanhoef AirSnitch paper (NDSS 2026) with proper detection logic. The GTK broadcast rate comparison with SN analysis is particularly well done — it catches the actual attack mechanism, not a proxy.

- **DEAUTH_FLOOD + DISCONNECT_ANOMALY**: Having both a fixed threshold and an adaptive 3-sigma baseline is the right architecture. The fixed threshold catches floods; the adaptive detector catches low-and-slow attacks below the flood threshold.

- **UNUSUAL_REASON_CODE**: Reason codes 6/7 making up >60% of deauths is a genuine attack signature — aireplay-ng defaults to code 7, and mdk4 uses these codes. The 60% threshold is conservative enough to avoid false positives from normal reason-7 roaming.

- **EVIL_TWIN_TOOL**: The two-pronged detection (MANA-style karma + Wifiphisher deauth-then-clone) catches real attack tooling behavior rather than OUI signatures.

- **ROGUE_MESH scoring model**: The three-tier scoring (standard + proprietary + advanced indicators) with a 50-point threshold is well-structured and resistant to false positives from any single benign signal.

---

## PRIORITY SUMMARY

| Priority | Rule | Issue | Fix Effort |
|----------|------|-------|------------|
| P0 | WIFI_PINEAPPLE | OUI-only path is security theater | Low — remove OUI fire path |
| P0 | KR00K_ATTACK | Detects normal roaming, not Kr00k | Medium — needs redesign or disable |
| P0 | SIGNAL_ANOMALY | Threshold fires on body shadowing | Low — raise threshold or disable |
| P1 | COVERT_CHANNEL | Uncalibrated, fires CRITICAL on noise | Low — demote severity, raise threshold |
| P1 | BURST_EXFIL | 8 Mbps catches file downloads | Low — raise threshold 10x |
| P1 | KRACK_ATTACK | 2017 CVE, threshold too low | Low — raise threshold, demote severity |
| P1 | Dead rules | KRACK/KR00K/REASSOC bypass engine | Medium — wire through rules engine |
| P2 | UNAUTHORIZED | Alert fatigue at conferences | Low — set score_points=0 |
| P2 | BLE_MAC_RANDOM | Every phone triggers it | Low — disable or demote |
| P2 | OPEN_NETWORK | Fires on all guest networks | Low — add longevity dampener |
| P2 | FLIPPER_WIFI | ESP32 OUI too broad | Low — add stability dampener |
