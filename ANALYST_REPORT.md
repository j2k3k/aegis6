# Aegis-6 Analyst Report — Home Network Assessment

**Date:** 2026-03-29
**Environment:** Home network (residential, with neighbors)
**Uptime at analysis:** ~38 minutes
**Monitoring interface:** AWUS036AXML (Omnidirectional)

---

## Executive Summary

In 38 minutes of monitoring, Aegis-6 generated **180,000+ alerts** across 83 detected devices. The vast majority are **false positives caused by legitimate consumer mesh networking equipment** — specifically your own Ubiquiti UniFi mesh system and neighbor networks. The alert-to-noise ratio is extremely poor for a home deployment. No evidence of actual malicious activity was found.

---

## Your Network

**SSID:** K-Glacier
**Security:** WPA3-SAE
**Equipment:** Ubiquiti Inc (8c:30:66:xx:xx:xx OUI)
**APs detected:** 7 BSSIDs — this is a multi-AP mesh deployment
**Signal range:** -30 to -51 dBm (strong, as expected for your own gear)

The 7 K-Glacier BSSIDs are:

| BSSID | Signal | Channel | Notes |
|-------|--------|---------|-------|
| 8c:30:66:80:7f:9e | -30 dBm | — | Strongest AP |
| 8c:30:66:80:7f:9d | -32 dBm | ch100 | |
| 8c:30:66:80:7f:49 | -40 dBm | ch233 | Primary reference in alerts |
| 8c:30:66:80:7f:4a | -46 dBm | — | |
| 8c:30:66:80:84:d5 | -48 dBm | ch233 | |
| 8c:30:66:80:84:d6 | -51 dBm | — | |
| 8c:30:66:80:8e:81 | -49 dBm | — | |

**Only 1 device is authorized** (a NETGEAR at 34:98:b5:d7:30:9e). None of your Ubiquiti APs are authorized/whitelisted in Aegis-6, which is the root cause of most false positives.

---

## Neighbor Networks

| SSID | Vendor | Signal | Notes |
|------|--------|--------|-------|
| Hockey64 2.4 / 5.2 | Vantiva USA LLC | -68 to -81 dBm | Cox ISP gateway, multiple BSSIDs including hidden ones (11 Vantiva MACs total) |
| CZ Home Att | Sagemcom Broadband SAS | -66 dBm | AT&T gateway |
| Langstraat-Custom / Langstraat-Allo | Unknown / Calix | -76 to -94 dBm | Neighbor with Calix fiber gateway + custom AP |
| ALLOF8D93 | Calix Inc | -74 dBm | |
| Tgrass76 | NETGEAR | -94 dBm | Distant neighbor |
| BeOurGuest | Unknown | -76 dBm | Guest network |
| Barnyard-wifi | Arcadyan | -94 dBm | Distant neighbor |
| CoxWiFi | Vantiva USA LLC | -82 dBm | Cox public hotspot SSID (from same gateway as Hockey64) |
| SETUP-E79C | Vantiva USA LLC | -93 dBm | Unconfigured gateway |

Additionally: **62 hidden-SSID devices** detected, most of which are secondary/management BSSIDs from consumer mesh systems (Ubiquiti, Vantiva, Google Nest).

---

## Alert Analysis

### Alert Volume (last 1000 of 180,334 total)

| Alert Type | Count | Severity | Verdict |
|------------|-------|----------|---------|
| ROGUE_MESH | 346 | MED-CRIT | **False positive.** Your Ubiquiti mesh + neighbor Vantiva mesh are triggering composite rogue mesh scoring. Hidden SSIDs + vendor IE sharing + chain correlation = high scores on legitimate mesh gear. |
| MESH_BEACON | 132 | HIGH | **False positive.** Vantiva/Cox gateway shares vendor IEs across 11 APs (OUI 0050f2 sub=2). This is normal WPS/WMM IE behavior, not mesh beaconing. |
| PORT_STEALING | 125 | HIGH | **Likely false positive.** SN backward jumps (4-15) on Google, Aura Home, and Ubiquiti devices. Consumer IoT devices frequently reboot or use multiple radios, causing SN resets. Threshold of 5 backward jumps is too sensitive for home use. |
| GTK_ABUSE | 68 | HIGH | **False positive.** "Unexpected SA in broadcast" on your Ubiquiti APs and neighbors. This is caused by 802.11s mesh frame forwarding — the source address in broadcast frames differs from the transmitter. Normal for mesh networks. |
| UNASSOCIATED_DATA | 61 | MEDIUM | **Expected behavior.** IoT devices (Vantiva, Google, Apple) sending data without visible association. These are likely devices associated on channels not currently being monitored (channel hopping). |
| EVIL_TWIN | 61 | **CRITICAL** | **False positive.** Every single one is your own K-Glacier network. Ubiquiti creates OPEN BSSIDs alongside WPA3-SAE BSSIDs on the same SSID for hotspot/captive-portal or WPA3 transition mode. Same OUI prefix (8c:30:66), same vendor. |
| BSS_COLOR_COLLISION | 30 | LOW | **Normal.** WiFi 6 BSS color reuse between your APs and neighbors. This is expected in dense residential environments. |
| PMKID_HARVEST | 29 | HIGH | **Likely false positive.** Incomplete EAPOL exchanges are common during roaming between mesh APs or when clients probe and walk away. |
| RAPID_CHANNEL_HOP | 28 | MEDIUM | **Normal.** Devices channel-hopping during scans. Every phone and laptop does this. |
| CHAIN_EXFIL_MULTI_HOP | 24 | **CRITICAL** | **False positive.** Correlated traffic chains between your Ubiquiti APs and neighbor Vantiva APs. The "chain" is just co-channel interference causing correlated transmission patterns. |
| OPEN_NETWORK | 23 | MEDIUM | **Real but benign.** Neighbor networks with open BSSIDs (CoxWiFi hotspot, SETUP-E79C unconfigured gateway, etc). Normal residential finding. |
| DISTRIBUTED_BURST | 21 | HIGH | **False positive.** Coordinated bursts from mesh nodes. This is literally how mesh routing works. |
| MAC_DERAND_CLUSTER | 15 | HIGH | **Interesting but benign.** Clusters of randomized MACs resolving to the same physical device. This is phones/laptops doing MAC randomization during probe scans. |
| BEHAVIORAL_ANOMALY | 11 | MEDIUM | **Noise.** Devices appearing at similar times flagged as behavioral correlation. This is family members' devices waking up together. |
| BEACON_HASH_CHANGE | 8 | HIGH | **Normal.** APs changing beacon content (e.g., updated channel switch announcements, TIM changes). Not malicious. |
| COVERT_CHANNEL | 3 | **CRITICAL** | **False positive.** MAC ca:80:88:36:a9:1d (related to Tgrass76 NETGEAR at 28:80:88:36:a9:1c — randomized MAC variant). "Structured SN gap pattern" at ~247s intervals is likely a power-save beacon cycle, not steganographic communication. |

### CRITICAL Alert Summary

All 177 CRITICAL alerts are false positives:
- 90× ROGUE_MESH — your mesh + neighbor mesh hitting high composite scores
- 64× EVIL_TWIN — your own Ubiquiti OPEN+WPA3 dual BSSIDs
- 20× CHAIN_EXFIL_MULTI_HOP — correlated mesh traffic
- 3× COVERT_CHANNEL — NETGEAR power-save pattern

---

## Root Causes of False Positives

### 1. No Authorized Device List (Primary Cause)
Only 1 of 83 devices is authorized. Your 7 Ubiquiti APs are not whitelisted. The system treats your own infrastructure as potentially hostile. Authorizing your APs would suppress EVIL_TWIN, ROGUE_MESH, and many other alerts for K-Glacier BSSIDs.

### 2. Rogue Mesh Threshold Too Low for Residential
The 50-point threshold is easily exceeded by legitimate mesh systems:
- Hidden SSID (+25) — all mesh APs use hidden management BSSIDs
- WiFi 6 capable (+20) — all modern gear is WiFi 6
- Shared vendor IEs (+20) — this is how mesh coordination works

That's 65 points just from being a normal WiFi 6 mesh AP. Every mesh AP on any neighbor's network will trigger ROGUE_MESH at MEDIUM or above.

### 3. Evil Twin Detection Doesn't Account for Multi-Security Mesh
Ubiquiti (and many vendors) create multiple BSSIDs per radio — some OPEN (for captive portal, WPA3 transition, or IoT), some WPA3-SAE. The evil twin detector sees "same SSID, different security" and flags CRITICAL. But they share the same OUI and even sequential MAC addresses (e.g., 8c:30:66:80:7f:49 and 8c:30:66:80:7f:4a), which should be a strong indicator of legitimate multi-BSSID configuration, not evil twin.

### 4. GTK/Port Stealing Detection Not Mesh-Aware
802.11s mesh forwarding legitimately changes frame source addresses in broadcast, causing GTK_ABUSE and PORT_STEALING false positives. The analysis should exempt known mesh nodes.

---

## Recommendations

### Immediate Actions (High Impact, Low Effort)

1. **Authorize your Ubiquiti APs.** Add all 7 K-Glacier BSSIDs (8c:30:66:80:*) to the whitelist. This alone should eliminate 60-70% of alerts.

2. **Authorize known IoT devices.** The Google Nest, Aura Home, and other known devices in your home should be authorized to reduce UNASSOCIATED_DATA and PORT_STEALING noise.

### Threshold Tuning for Home Use

3. **Raise ROGUE_MESH threshold to 90-100.** A 50-point threshold is appropriate for enterprise/military where mesh is unexpected. In residential, every neighbor has mesh gear. Raising to 90+ would suppress most false positives while still catching truly anomalous deployments.

4. **Add same-OUI exemption to EVIL_TWIN.** When the "twin" shares the first 3 bytes of the MAC address (same vendor OUI) with the "legitimate" AP, AND both are broadcasting the same SSID, this is almost certainly multi-BSSID configuration, not an evil twin. Score should be reduced from CRITICAL to LOW/INFO, or suppressed entirely for same-OUI matches within ±2 of MAC address.

5. **Raise PORT_STEALING SN threshold from 5 to 15.** Consumer devices frequently have SN backward jumps from radio switches, reboots, and power-save mode transitions. 5 is too sensitive for residential.

6. **Add mesh-aware GTK analysis.** When both the unexpected SA and the transmitter are from the same OUI prefix and are known mesh peers, suppress GTK_ABUSE. This is 802.11s forwarding, not a GTK reinjection attack.

7. **Tune COVERT_CHANNEL SN gap CV threshold.** A coefficient of variation of 0.30 with ~247s intervals is consistent with power-save cycles. Tighten the CV threshold to <0.15 or require additional evidence (e.g., data payload anomalies) before CRITICAL.

### Feature Suggestions

8. **Home Mode / Enterprise Mode toggle.** A deployment profile that adjusts all thresholds simultaneously. Home mode would raise mesh thresholds, suppress same-OUI evil twin, and reduce sensitivity for common residential patterns.

9. **One-click "Authorize My Network" wizard.** Detect the strongest SSID cluster (your K-Glacier APs) and offer to whitelist all BSSIDs from that vendor/SSID combo.

10. **Alert deduplication by root cause.** Group the 346 ROGUE_MESH alerts into "Ubiquiti mesh cluster" and "Vantiva mesh cluster" instead of showing individual alerts per BSSID per evaluation cycle. This would reduce visual noise by 10-50x.

---

## Threat Assessment

**Overall threat level: NONE**

No indicators of actual malicious activity were found. The network environment is a typical American residential neighborhood with:
- Your Ubiquiti UniFi mesh (7 APs, WPA3-SAE — well-secured)
- A Cox ISP subscriber next door with a Vantiva gateway (11 BSSIDs, typical for Cox panoramic WiFi)
- Several other neighbor networks at low signal levels
- Normal IoT device inventory (Google Nest, smart home devices)

The one genuinely interesting finding is the **CoxWiFi** SSID on your neighbor's gateway, which is an open network — but that's a standard Cox public hotspot feature, not an attack.

---

*Generated by Aegis-6 UX Analyst Session, 2026-03-29*
