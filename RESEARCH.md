# Aegis-6 Wireless Threat Detection Research

> Compiled March 2026 for KernelCon presentation and post-conference development.

## 1. WiFi 6 (802.11ax) Attack Surface

### 1.1 Frame Manipulation via Queue/Buffer Exploitation

A fundamental flaw in the IEEE 802.11 standard allows adversaries to manipulate queued/buffered frames on access points. By spoofing power-save signaling, an attacker forces an AP to queue frames destined for a target client, then retrieves them by spoofing the client's wake. The frames leak in plaintext because the AP clears the session key upon forced disassociation.

**Detection opportunity for Aegis-6:** Monitor for anomalous power-save state transitions — a client that oscillates between sleep and awake states at unnatural frequency (sub-second cycling) is a strong indicator. Track frame sequence numbers to detect gaps consistent with frame theft.

**Reference:** Schepers, D. et al. "Framing Frames: Bypassing Wi-Fi Encryption by Manipulating Transmit Queues" (USENIX Security 2023)

### 1.2 SSID Confusion Attack (CVE-2023-52424)

The IEEE 802.11 standard does not require the SSID to be authenticated during the 4-way handshake. The PMK derivation process produces identical PMKs for networks sharing credentials regardless of SSID, allowing an attacker to trick a client into connecting to a less-secure network.

**Detection opportunity for Aegis-6:** Track SSID-to-BSSID bindings over time. Alert when a known BSSID suddenly advertises a different SSID, or when a client that consistently associates with SSID-A is observed associating with SSID-B sharing the same authentication characteristics. Monitor for deauth floods preceding SSID switches — the attack requires forcing disassociation first.

**Reference:** Vanhoef, M. "SSID Confusion" (Top10VPN, May 2024)

### 1.3 BSS Color Spoofing

WiFi 6 introduces BSS Coloring (6-bit field, values 1-63) for spatial reuse. A receiver uses BSS color to distinguish intra-BSS vs. inter-BSS frames and applies OBSS PD thresholds accordingly. An attacker can spoof BSS color to force neighboring APs to ignore their own clients' frames or to cause CCA threshold manipulation.

**Detection opportunity for Aegis-6:** Track BSS color assignments per BSSID. Alert on color changes (legitimate color changes happen rarely). Detect color collisions between co-channel APs that shouldn't share colors. Flag unusually aggressive OBSS PD threshold overrides visible in HE Operation elements.

### 1.4 OFDMA Resource Unit Manipulation

WiFi 6 OFDMA allocates subcarrier groups (Resource Units) to individual clients via trigger frames. A rogue AP can issue trigger frames claiming authority over RU allocation, potentially starving legitimate clients or creating covert side-channels via RU timing patterns.

**Detection opportunity for Aegis-6:** Parse trigger frames from radiotap captures. Profile normal RU allocation patterns per AP and alert on deviations — particularly trigger frames from BSSIDs not seen in beacon frames, or RU patterns inconsistent with observed client counts.

### 1.5 Target Wake Time (TWT) Abuse

WiFi 6 TWT allows APs to negotiate sleep schedules with clients for power savings. An attacker can forge TWT teardown frames to prevent a client from ever entering power-save, draining battery, or forge TWT agreements to create predictable windows where a client is guaranteed awake (enabling targeted attacks).

**Detection opportunity for Aegis-6:** Track TWT agreements observed in management frames. Alert on TWT teardowns from non-AP sources or TWT agreements with suspiciously short service periods.

### 1.6 FragAttacks (Fragmentation & Aggregation Attacks)

WiFi 6's dynamic fragmentation makes it particularly vulnerable to mixed-key and fragment-cache attacks. An attacker can inject malicious fragments that get reassembled with legitimate fragments, bypassing encryption.

**Detection opportunity for Aegis-6:** Monitor fragment counts per client. WiFi 6 dynamic fragmentation is rare in practice — any fragmentation activity is suspicious in most environments. Track fragment sequence continuity and alert on gaps or resets.

**Reference:** Vanhoef, M. "FragAttacks" (fragattacks.com, 2021)

## 2. Classic WiFi Attacks (Still Relevant)

### 2.1 Deauthentication Floods

Despite 802.11w/PMF, deauth attacks remain viable because: (a) most legacy clients don't support PMF, (b) PMF is optional in WPA2 mixed-mode, and (c) research has found unspecified edge cases in 802.11w that still allow denial-of-service.

**Current Aegis-6 capability:** Basic deauth burst detection exists in the rules engine.

**Enhancement opportunity:** Implement statistical baseline — track average deauth frames per minute over a training window, then alert on outliers (>3σ). Add source localization via per-tap RSSI correlation (triangulation with 3+ sensors). Differentiate between broadcast deauths (indiscriminate) vs. targeted deauths (specific client MAC) — targeted deauths are far more suspicious.

### 2.2 Evil Twin / Rogue AP Detection

**Current Aegis-6 capability:** Baseline comparison and anomaly scoring exist.

**Enhancement opportunities from research:**

1. **Clock skew fingerprinting** (Jana & Kasera, MobiCom 2008): Extract IEEE 802.11 TSF timestamps from beacon frames. Each AP's oscillator has a unique drift rate (~1-50 ppm). By fitting a linear regression to TSF vs. local clock over 60+ seconds, generate a clock skew "fingerprint" that persists across MAC changes and is extremely difficult to forge. Alert when a new AP appears with the same SSID but different clock skew.

2. **RSSI profiling with Gaussian mixture models** (Sheng et al.): Build RSSI distribution profiles for each known AP from multiple observation points. Due to antenna diversity, RSS follows a mixture of Gaussians. A rogue AP at a different physical location will have a fundamentally different RSSI distribution even with same power output.

3. **Beacon interval jitter analysis:** Legitimate APs maintain extremely stable beacon intervals (typically 102.4ms ± <0.1ms). Software-based fake APs (hostapd on laptops, WiFi Pineapple) show measurably higher jitter due to OS scheduling. Track beacon interval standard deviation per BSSID.

4. **RSN IE / capability fingerprinting:** Deep-compare RSN Information Elements between suspected rogue and known legitimate AP. Byte-level differences in cipher suites, AKM suites, RSN capabilities, and PMKID lists are strong differentiators.

### 2.3 PMKID Harvesting

PMKID extraction allows offline WPA2 cracking without capturing a full handshake. A single authentication frame contains the hash. WPA3-SAE makes captured handshakes useless for offline cracking.

**Detection opportunity for Aegis-6:** Monitor for authentication frames where only the first EAPOL message is sent (no completed handshake). A pattern of single EAPOL-1 frames from the same source MAC hitting multiple BSSIDs is a strong PMKID harvesting indicator.

### 2.4 Kr00k (CVE-2019-15126)

After disassociation, vulnerable Broadcom/Cypress chipsets encrypt remaining buffer contents with an all-zero temporal key. An attacker triggers disassociation, then captures the zero-key-encrypted frames.

**Detection opportunity for Aegis-6:** After any disassociation event, examine subsequent data frames from the disassociated client. Frames encrypted with a zeroed key have detectable statistical properties in the IV/nonce fields. Cross-correlate disassociation events with immediate data frame bursts — legitimate disassociations don't produce post-disassoc data frames.

## 3. BLE Threat Detection

### 3.1 Link-Layer Relay Attacks

NCC Group demonstrated the world's first link-layer BLE relay attack, bypassing all upper-layer encryption because it operates below the Bluetooth stack. The attack uses commodity hardware to relay BLE signals over arbitrary distances, defeating proximity-based authentication in vehicles, smart locks, and building access systems.

**Detection opportunity for Aegis-6:** Monitor BLE advertisement timing consistency. A relayed BLE signal adds measurable latency (typically 8-30ms round-trip). Track connection interval stability — relayed connections show higher jitter. Monitor for duplicate BLE advertisements appearing from different physical directions (if using multiple BLE receivers).

**Reference:** NCC Group "BLE Relay Attack" (May 2022)

### 3.2 BLE MAC De-Randomization

Despite BLE address randomization (15-minute rotation per spec), devices remain trackable through:

1. **Payload fingerprinting:** Advertising payload data often contains static identifiers (manufacturer-specific data, service UUIDs) that persist across MAC rotations. The "address-carryover algorithm" exploits asynchronous timing between payload updates and MAC rotation to link old-MAC → new-MAC.

2. **RSSI-based correlation:** Formulating MAC association as a linear assignment problem combining time-based cost and signal-strength-based cost can re-identify devices through rotation events.

3. **Clock skew extraction:** Even with randomized MACs, BLE transmitter clock skews are hardware-intrinsic and persist.

4. **Allowlist side-channels:** Recent research (ACM TOPS 2025) demonstrated that BLE allowlist behavior leaks whether a target device is in the advertising device's allowlist, enabling tracking.

**Current Aegis-6 capability:** Basic BLE scanning via Bleak exists.

**Enhancement opportunity:** Implement a BLE identity clustering pipeline: extract manufacturer data, service UUIDs, TX power, and advertising interval. Cluster advertisements by feature vector (ignoring MAC). When a new MAC appears with the same cluster signature as a recently-disappeared MAC, flag as same physical device.

### 3.3 BLE Beacon Injection

Malicious BLE beacons can spoof iBeacon/Eddystone identifiers to trigger automated actions on nearby devices (phishing URLs via Eddystone-URL, location spoofing via iBeacon).

**Detection opportunity for Aegis-6:** Track beacon UUID stability. Alert when a known beacon UUID appears from an unexpected RSSI range or at an unexpected location. Detect clone beacons by monitoring for duplicate UUIDs with different signal characteristics.

## 4. RF Fingerprinting & Signal Analysis

### 4.1 Hardware-Intrinsic RF Fingerprinting

Every wireless transmitter has unique hardware imperfections from manufacturing — I/Q imbalance, carrier frequency offset (CFO), power amplifier nonlinearity, DAC quantization noise. These create a unique "RF-DNA" that is:

- **Unclonable** — derived from physical semiconductor properties
- **Persistent** — stable over time for a given device
- **Passive** — extractable by a receiver without cooperation from the transmitter

**Implementation for Aegis-6 (achievable with SDR, stretch goal for MT7921AU):**

1. **Carrier Frequency Offset (CFO) extraction:** Measure the frequency offset between received signal and expected carrier. Each transmitter's oscillator has a unique offset (typically ±20 ppm). Extractable from preamble of any 802.11 frame.

2. **I/Q imbalance signature:** Measure amplitude and phase imbalance between in-phase and quadrature components. Requires raw I/Q samples (SDR-only for now).

3. **Transient analysis:** The power-on transient of each transmitter has a unique "signature" shape in the time domain. Capture the first ~10μs of each transmission.

**Practical approach for Aegis-6 (MT7921AU):** Focus on what's extractable from radiotap headers — RSSI patterns, noise floor, SNR, per-antenna signal levels if available. Build per-device signal profiles using these coarser features.

**Reference:** Sands Journal "Radio Frequency Fingerprint Identification for IoT: A Survey" (2024); Brik et al. "PARADIS" (MobiCom 2008)

### 4.2 Clock Skew Fingerprinting (Implementable Now)

TSF timestamps in beacon frames reveal AP oscillator drift. This technique requires no special hardware beyond monitor mode.

**Algorithm:**
1. Capture beacon timestamps (TSF field) and local receive time for 60-120 seconds
2. Linear regression: TSF = α × local_time + β
3. Clock skew = α - 1 (typically in range of 1-50 parts per million)
4. Skew is stable to within ~1 ppm across sessions

**Key insight:** Two APs with the same SSID/BSSID but different clock skews indicate an evil twin. A single AP that suddenly changes clock skew indicates a device swap.

**Reference:** Jana, S. & Kasera, S. "On Fast and Accurate Detection of Unauthorized Wireless Access Points Using Clock Skews" (MobiCom 2008)

### 4.3 Beacon Interval Stability Analysis

Legitimate enterprise APs use hardware-timed beacons with sub-microsecond jitter. Software APs (attack tools) use OS-scheduled beacons with 1-10ms jitter.

**Algorithm:**
1. Collect N consecutive beacon timestamps (N ≥ 100)
2. Compute inter-beacon intervals
3. σ_interval < 0.5ms → hardware AP (normal)
4. σ_interval > 2ms → likely software AP (suspicious)

## 5. Machine Learning & Statistical Detection

### 5.1 Autoencoder Anomaly Detection (Recommended)

Train an autoencoder on "normal" wireless environment features. At runtime, high reconstruction error signals anomalous behavior. This is unsupervised — no labeled attack data needed.

**Architecture for Aegis-6:**
- Input features per time window (e.g., 30-second window):
  - Device count, new device count, disappeared device count
  - Mean/std/max RSSI, mean/std signal jitter
  - Deauth frame count, probe request count
  - Management frame ratio, data frame ratio
  - Channel utilization per band
  - Beacon count vs. expected (based on known APs × beacon interval)
- Architecture: 3-layer encoder (input → 32 → 16 → 8), symmetric decoder
- Loss: MSE reconstruction error
- Threshold: Training data 99th percentile reconstruction error

**Implementation note:** Use NumPy only (already a dependency). No PyTorch/TensorFlow needed for a small autoencoder. Alternatively, scikit-learn's isolation forest or LOF (Local Outlier Factor) are even simpler.

**Reference:** "Efficient Real-Time Anomaly Detection in IoT Using One-Class Autoencoder" (MDPI Electronics, 2025)

### 5.2 Behavioral Profiling / Pattern of Life

Build per-device behavioral baselines over time:

- **Temporal patterns:** When does device appear/disappear? Regularity score.
- **Association patterns:** Which APs does it associate with? Changes from normal?
- **Traffic patterns:** Frame type distribution, data rates used, bandwidth consumption patterns
- **Probe behavior:** Directed probe requests reveal previously-connected SSIDs. A device suddenly probing for networks it's never probed before is suspicious.

**Alert triggers:**
- Device present outside its normal time window
- Device associating with AP it has never used
- Significant change in traffic pattern (e.g., a camera that normally sends 500kbps suddenly sending 5Mbps — possible exfiltration)
- New device mimicking the probe behavior of an existing device (possible cloning)

### 5.3 Sequential Pattern Mining for Attack Chains

Many wireless attacks follow predictable sequences. Mine for temporal patterns:

- Deauth flood → new AP appears with same SSID → client association to new AP = **Evil Twin attack chain**
- Probe request burst → authentication attempt → single EAPOL → move to next AP = **PMKID harvesting sweep**
- BLE advertisement burst → GAP connection → rapid characteristic reads → disconnect = **BLE reconnaissance**
- Multiple disassociations → zero-key data frames = **Kr00k exploitation**

**Implementation:** Sliding window event correlation (extend existing `correlation.py`). Define attack chain templates as sequences of event types with timing constraints.

## 6. Advanced Passive Monitoring Techniques

### 6.1 Multi-Sensor Trilateration

With 3+ monitoring sensors (Raspberry Pi taps), triangulate the physical location of any transmitter using RSSI-based distance estimation.

**Algorithm:**
1. Each sensor reports RSSI for a given MAC
2. Convert RSSI to estimated distance using log-distance path loss model: `d = 10^((RSSI_ref - RSSI) / (10 × n))` where n = path loss exponent (2.0-4.0 depending on environment)
3. Trilaterate using least-squares circle intersection
4. Accuracy: 2-5 meters indoors (sufficient for room-level localization)

**Use case:** Locate rogue APs, identify which physical device is generating malicious traffic.

### 6.2 WiFi Passive Radar Concepts

WiFi signals can be used for passive radar — detecting physical movement by cross-correlating reference signals (direct path from AP) with surveillance signals (reflections from moving objects). While full implementation requires SDR, simplified concepts apply:

**Practical for Aegis-6:** Monitor CSI-like metrics available through driver statistics — sudden changes in noise floor, signal quality fluctuations correlated with movement. Useful for detecting physical approach to secured equipment.

### 6.3 Spectrum Anomaly Detection

Monitor the full 2.4GHz + 5GHz + 6GHz spectrum for anomalies:

- **Jamming detection:** Sustained elevation of noise floor on specific channels
- **Unknown emitters:** Transmissions that don't match any known 802.11 or BLE protocol
- **Channel hopping analysis:** Detect devices using FHSS patterns that might indicate covert communication

### 6.4 Probe Request Intelligence

Directed probe requests are an intelligence goldmine:

- **Network history exposure:** Devices broadcast SSIDs of previously-connected networks
- **Device owner profiling:** Hotel WiFi names, airline lounge SSIDs, corporate network names
- **Geolocation inference:** If a device probes for "Starbucks_WiFi" and "LAX_Free_WiFi", its travel history is partially revealed
- **Tracking:** Directed probe patterns are quasi-unique identifiers even with MAC randomization

**Current Aegis-6 capability:** Probes are captured but not deeply analyzed.

**Enhancement:** Build a probe request database. Cluster devices by probe set similarity. Alert when a new device arrives probing for the same networks as a known device (possible MAC rotation) or when a device probes for a network that is inconsistent with its profile.

## 7. Nzyme Architecture Lessons

Nzyme (open source WIDS) provides architectural patterns worth studying:

1. **Multi-tap architecture:** Central node + distributed Raspberry Pi taps. Each tap captures and forwards raw frames. Central node correlates and alerts.
2. **Bandit detection:** Pre-configured signatures for known attack tools (Pwnagotchi, WiFi Pineapple, Flipper Zero ESP32).
3. **Trilateration:** 3+ taps enable physical device location.
4. **Ethernet monitoring:** Mirror port analysis for DNS tunneling, beaconing, and anomalous connections.

**Relevance to Aegis-6:** The multi-tap model could be a post-KernelCon evolution. For the con, single-sensor with GPS is sufficient. Post-con, adding tap support would enable trilateration and coverage for larger venues.

## 8. Novel Detection Concepts (Groundbreaking Opportunities)

### 8.1 Temporal Entropy Scoring

**Novel concept:** Compute Shannon entropy over a device's behavioral feature vector across time windows. Legitimate devices have low temporal entropy (predictable patterns). Attack devices have high entropy (erratic, adaptive behavior).

**Features for entropy calculation:**
- Frame type distribution per window
- Beacon interval consistency
- Channel dwell time pattern
- Probe request frequency
- Association/disassociation rate

A device with entropy score > threshold over N consecutive windows gets flagged. This is genuinely novel — existing WIDS tools don't use temporal entropy as a first-class detection signal.

### 8.2 Cross-Protocol Correlation (WiFi × BLE)

**Novel concept:** Correlate WiFi and BLE activity from the same physical device. Most smartphones and laptops emit both WiFi and BLE simultaneously. By correlating:

- Temporal co-occurrence (WiFi device appears/disappears at same time as BLE device)
- RSSI correlation (signal strength tracks together as device moves)
- Manufacturer correlation (Apple OUI on WiFi + Apple BLE advertisement data)

You can:
1. **De-anonymize:** Link a randomized BLE MAC to a randomized WiFi MAC to a device identity
2. **Detect spoofing:** A "MacBook" WiFi device with no corresponding BLE advertisement is suspicious
3. **Detect relay attacks:** WiFi and BLE signals from the "same device" arriving from different physical directions

**This is unique to Aegis-6** — no open-source tool monitors both WiFi and BLE simultaneously with cross-protocol correlation. This is the KernelCon differentiator.

### 8.3 Adversarial Presence Detection

**Novel concept:** Detect the *presence of an attacker's monitoring equipment* even if they're not actively attacking yet.

Indicators:
- Monitor-mode device present (no association, but probe responses are captured)
- Unusual channel-hopping pattern (legitimate clients don't channel-hop)
- Passive receiver RF leakage — some WiFi adapters in monitor mode leak small amounts of RF from their local oscillator (detectable with SDR at close range)
- Frame injection signatures — even "passive" capture cards sometimes ACK frames, revealing their presence

### 8.4 Cryptographic Downgrade Chain Detection

**Novel concept:** Detect multi-stage attacks that progressively weaken security:

1. Deauth from WPA3 network
2. Client reconnects to same-SSID with WPA2 (transition mode)
3. Deauth again
4. Client reconnects to open network (evil twin)

Track the "security trajectory" of each client. Any downward trajectory (WPA3 → WPA2 → WPA → Open) is an active attack indicator, even if each individual step could be innocent.

## 9. Implementation Priority Backlog

### Pre-KernelCon (High Impact, Achievable)

| # | Feature | Effort | Impact | Module |
|---|---------|--------|--------|--------|
| 1 | Cross-protocol WiFi×BLE correlation | 2-3 days | **Groundbreaking** | New: `cross_protocol.py` |
| 2 | Clock skew fingerprinting (TSF-based) | 1-2 days | High | `analysis.py` or new: `clock_skew.py` |
| 3 | Beacon interval jitter analysis | 0.5 day | High | `analysis.py` |
| 4 | Attack chain template matching | 1-2 days | High | `correlation.py` |
| 5 | PMKID harvesting detection | 0.5 day | High | `rules_engine.py` |
| 6 | Enhanced deauth statistics (baseline + σ) | 0.5 day | Medium | `analysis.py` |
| 7 | Probe request intelligence database | 1 day | Medium | New: `probe_intel.py` |
| 8 | Temporal entropy scoring | 1 day | **Novel** | `risk_scoring.py` |
| 9 | BLE identity clustering (de-randomization) | 1-2 days | High | `ble_handler.py` |
| 10 | Cryptographic downgrade chain detection | 0.5 day | Medium | `correlation.py` |

### Post-KernelCon (Larger Scope)

| # | Feature | Effort | Impact | Notes |
|---|---------|--------|--------|-------|
| 11 | Autoencoder anomaly detection | 3-5 days | High | NumPy-only, train on baseline data |
| 12 | Multi-tap sensor architecture | 1-2 weeks | **Architecture** | Distributed Pi taps with central node |
| 13 | RSSI-based trilateration | 2-3 days | High | Requires multi-tap |
| 14 | Bandit device signatures | 1 day | Medium | Pwnagotchi, Pineapple, Flipper Zero |
| 15 | RSN IE deep comparison | 1 day | Medium | Byte-level rogue AP detection |
| 16 | Full RF fingerprinting (SDR) | 2+ weeks | **Groundbreaking** | Requires HackRF/USRP, new hardware |
| 17 | Behavioral profiling + pattern of life | 1 week | High | Requires extended data collection |
| 18 | WiFi CSI sensing integration | 2+ weeks | Research | Requires compatible hardware/driver |
| 19 | Sequential pattern mining for attack chains | 1 week | High | Sliding window event correlation |
| 20 | Adversarial presence detection | 1-2 weeks | **Novel** | Monitor-mode device detection |

## 10. Key Academic References

1. Vanhoef, M. & Piessens, F. "Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2" (CCS 2017)
2. Vanhoef, M. "FragAttacks: Security Flaws in All Wi-Fi Devices" (USENIX Security 2021)
3. Vanhoef, M. & Ronen, E. "Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd" (IEEE S&P 2020)
4. Jana, S. & Kasera, S. "On Fast and Accurate Detection of Unauthorized Wireless Access Points Using Clock Skews" (MobiCom 2008)
5. Brik, V. et al. "Wireless Device Identification with Radiometric Signatures" (MobiCom 2008)
6. Schepers, D. et al. "Framing Frames: Bypassing Wi-Fi Encryption by Manipulating Transmit Queues" (USENIX Security 2023)
7. NCC Group "BLE Relay Attacks" (2022)
8. "Tracking Anonymized Bluetooth Devices" (PoPETS 2019)
9. "Breaking BLE MAC Address Randomization with Allowlist-Based Side Channels" (ACM TOPS 2025)
10. Uras, M. et al. "WiFi Fingerprinting and Tracking" (Computer Networks 2022)
11. "A Comprehensive Survey on Radio Frequency Fingerprinting" (Computer Networks 2022)
12. "Clusters in Chaos: A Deep Unsupervised Learning Paradigm for Network Anomaly Detection" (JNCA 2024)
13. "Real-time Detection of Wi-Fi Attacks Using Hybrid Deep Learning Models" (Scientific Reports 2025)
14. "A Survey of Wireless Sensing Security" (arXiv 2024)

---

*This document is a living reference. Update as new research is published and as Aegis-6 capabilities evolve.*
