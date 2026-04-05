"""Aegis-6 alert descriptions (#8): Translate technical anomaly codes into plain English."""

ALERT_INFO = {
    "EVIL_TWIN": {
        "title": "Evil Twin Access Point Detected",
        "icon": "🔴",
        "summary": "A rogue access point is impersonating a known network with the same SSID but different hardware address or weaker security.",
        "what_it_means": "An attacker may have set up a fake AP to lure users into connecting and intercept all network traffic, steal credentials, and inject malicious content.",
        "action": "1. Identify the physical location using signal strength.\n2. Alert users on the legitimate network.\n3. Consider enabling countermeasures to disrupt the rogue AP.\n4. Document the BSSID for incident response.",
    },
    "DEAUTH_FLOOD": {
        "title": "Deauthentication Flood Attack",
        "icon": "🔴",
        "summary": "A high volume of disconnect (deauthentication) frames is forcing devices off the network.",
        "what_it_means": "Attackers use deauth floods to disconnect clients so they reconnect to a rogue AP (evil twin), or to capture WPA handshakes for offline cracking.",
        "action": "1. Check for an evil twin AP on the same or adjacent channel.\n2. Identify the source device — may be spoofing the AP's address.\n3. If 802.11w (MFP) is enabled, clients should be protected.\n4. Enable countermeasures if authorized.",
    },
    "KARMA_ATTACK": {
        "title": "Karma/MANA Rogue AP Detected",
        "icon": "🔴",
        "summary": "An access point is responding to probe requests for many different network names.",
        "what_it_means": "A sophisticated MITM tool (like WiFi Pineapple) tricks devices into auto-connecting by impersonating any saved network.",
        "action": "1. Locate the device physically — likely within 50-100ft.\n2. Note all SSIDs it's responding to.\n3. Alert all personnel to forget saved open networks.\n4. Enable countermeasures to disrupt the rogue AP.",
    },
    "PMKID_HARVEST": {
        "title": "PMKID Credential Harvesting",
        "icon": "🟠",
        "summary": "Multiple key exchange attempts detected, likely attempting to capture a PMKID hash for offline password cracking.",
        "what_it_means": "An attacker is extracting the PMKID from the AP's first EAPOL message without requiring a connected client. The PMKID can be cracked offline to recover the WiFi password.",
        "action": "1. Ensure the target AP uses a strong, long passphrase (15+ chars).\n2. Consider migrating to WPA3-SAE which is resistant to this attack.\n3. Document the attacking device's MAC address.",
    },
    "VOLUME_EXFIL": {
        "title": "Possible Data Exfiltration — High Volume",
        "icon": "🟠",
        "summary": "An unusually large amount of data is being transmitted by a device in a short time window.",
        "what_it_means": "This could indicate a compromised device uploading stolen data, a rogue relay device, or legitimate activity like large file transfers or video calls.",
        "action": "1. Identify the device and check if the traffic is expected.\n2. Check what AP it's connected to.\n3. If unexpected, investigate the device physically.\n4. Cross-reference with chain detection alerts.",
    },
    "BURST_EXFIL": {
        "title": "Possible Data Exfiltration — Burst Pattern",
        "icon": "🟠",
        "summary": "A device is transmitting data in rapid bursts — a pattern associated with automated data exfiltration tools.",
        "what_it_means": "Exfiltration malware often sends data in short, intense bursts to minimize detection window, distinct from normal browsing or streaming.",
        "action": "1. Identify the device and verify its purpose.\n2. Check the burst timing against other devices (chain detection).\n3. Capture traffic with PCAP for forensic analysis.",
    },
    "REGULAR_TIMING_EXFIL": {
        "title": "Possible Data Exfiltration — Machine Timing",
        "icon": "🟠",
        "summary": "A device is transmitting at extremely regular intervals — characteristic of automated/scripted activity.",
        "what_it_means": "Human network usage has natural variation. When transmissions are metronomically regular, it suggests automated processes like malware beaconing or scheduled exfiltration.",
        "action": "1. Identify the device — could be IoT sensor (benign) or malware.\n2. Check the interval and data volume.\n3. Compare against known IoT devices in the environment.",
    },
    "CHAIN_EXFIL_MULTI_HOP": {
        "title": "Multi-Device Exfiltration Chain Detected",
        "icon": "🔴",
        "summary": "Multiple devices appear to be coordinating to relay data — when one transmits, another transmits shortly after.",
        "what_it_means": "Sophisticated exfiltration where data is passed through a chain of devices to avoid direct communication between the compromised source and attacker's exit point.",
        "action": "1. Map all devices in the chain and their physical locations.\n2. Check if any device is in an unusual location.\n3. Start PCAP capture on the suspected exit device.\n4. Consider isolating suspected devices from the network.",
    },
    "P2P_RELAY_CHAIN": {
        "title": "WiFi Direct Relay Chain Detected",
        "icon": "🔴",
        "summary": "Multiple devices are communicating via WiFi Direct (peer-to-peer) in a chain pattern, bypassing corporate access points.",
        "what_it_means": "WiFi Direct allows devices to communicate without an AP. A chain of P2P connections creates a covert data path that traditional monitoring won't see.",
        "action": "1. Identify all devices in the chain.\n2. Check action frames for setup — look at timestamps.\n3. Physically locate end-of-chain devices (likely near exits).",
    },
    "DISTRIBUTED_BURST": {
        "title": "Distributed Data Burst Detected",
        "icon": "🟠",
        "summary": "Multiple devices simultaneously transmitted large amounts of data, suggesting coordinated activity.",
        "what_it_means": "Data may be split across multiple devices to stay below individual detection thresholds, with reassembly at the destination.",
        "action": "1. Check if the devices are associated with the same AP.\n2. Note the aggregate volume — may exceed any single device's transmission.\n3. Cross-reference with chain detection for relay patterns.",
    },
    "SIGNAL_ANOMALY": {
        "title": "Signal Strength Anomaly",
        "icon": "🟡",
        "summary": "A device's signal strength changed dramatically, indicating physical movement, replacement, or spoofing.",
        "what_it_means": "If an AP's signal suddenly shifts 20+ dBm without physical changes, it may have been replaced by a rogue device at a different location.",
        "action": "1. Verify the AP is still in its expected location.\n2. Check if the BSSID has changed SSIDs or security settings.\n3. Compare against baseline if available.",
    },
    "BSS_COLOR_COLLISION": {
        "title": "BSS Color Collision",
        "icon": "🟡",
        "summary": "Two access points are using the same WiFi 6 BSS color, indicating misconfiguration or spoofing.",
        "what_it_means": "BSS color is a WiFi 6 feature for spatial reuse. Collisions are normally avoided automatically; if two unrelated APs share a color, one may be spoofing.",
        "action": "Verify both APs are legitimate and from the same network.",
    },
    "TWT_ANOMALY": {
        "title": "Suspicious Target Wake Time Configuration",
        "icon": "🟡",
        "summary": "An access point has an unusual TWT (Target Wake Time) configuration for covert data transfer scheduling.",
        "what_it_means": "TWT is a WiFi 6 power-saving feature. Unusual configurations might be used to synchronize covert device wake/transmit cycles.",
        "action": "Investigate the AP and check if TWT settings match expected policy.",
    },
    "NO_MFP": {
        "title": "No Management Frame Protection",
        "icon": "ℹ️",
        "summary": "This access point doesn't use 802.11w Management Frame Protection, making it vulnerable to deauthentication attacks.",
        "what_it_means": "Without MFP, any attacker can forge deauthentication frames and disconnect clients. MFP is required for WPA3 and recommended for all WPA2 networks.",
        "action": "Recommend enabling 802.11w (PMF) on this access point.",
    },
    "P2P_ACTION": {
        "title": "WiFi Direct Activity",
        "icon": "ℹ️",
        "summary": "A device is using WiFi Direct (peer-to-peer) communication.",
        "what_it_means": "WiFi Direct is used by AirDrop, Nearby Share, printers, and other devices. Often benign but should be tracked in secure environments.",
        "action": "Monitor for P2P chain patterns. Individual P2P is usually normal.",
    },
    "BASELINE_NEW_DEVICE": {
        "title": "New Device (Not in Baseline)",
        "icon": "🟠",
        "summary": "A device was detected that wasn't present in the saved baseline scan.",
        "what_it_means": "This device is new since the last baseline was taken. Could be a legitimate addition or an unauthorized device.",
        "action": "Verify the device is authorized and add to baseline if legitimate.",
    },
    "BASELINE_MISSING_DEVICE": {
        "title": "Missing Device (Was in Baseline)",
        "icon": "🟡",
        "summary": "A device from the baseline is no longer detected.",
        "what_it_means": "Could mean the device was removed, is powered off, or was replaced with a rogue device using a different BSSID.",
        "action": "Verify the device is still physically present and operational.",
    },
    "BASELINE_CHANGED_SECURITY": {
        "title": "Security Configuration Changed",
        "icon": "🟠",
        "summary": "A device's security settings have changed since the baseline.",
        "what_it_means": "Could indicate a configuration change by IT, or an attacker replaced/compromised the AP with weaker security.",
        "action": "Verify with IT if the change was intentional.",
    },
    "ROGUE_MESH": {
        "title": "🔴 Rogue WiFi 6 Mesh Network Detected",
        "icon": "🔴",
        "summary": "Multiple indicators suggest a hidden WiFi 6 mesh network — devices with hidden SSIDs, HE capabilities, correlated timing, and no association to known APs.",
        "what_it_means": "A set of rogue devices appears to be running a covert mesh network using WiFi 6 features for exfiltration or surveillance infrastructure.",
        "action": "1. IMMEDIATE: Map all devices in the mesh using signal strength triangulation.\n2. Start PCAP capture on the channels where mesh devices operate.\n3. Use directional antenna to locate physical devices.\n4. Check for WDS/4-addr frames to map the mesh topology.\n5. Cross-reference MAC fingerprint clusters to identify device hardware.\n6. Consider enabling countermeasures to disrupt the mesh.\n7. Preserve evidence for incident response.",
    },
    "SHARED_PROBE_SSID": {
        "title": "Mesh Discovery Probing Detected",
        "icon": "🟠",
        "summary": "Multiple devices are probing for the same SSID that no access point broadcasts.",
        "what_it_means": "Rogue mesh devices probe for their shared hidden SSID to find peers. 3+ devices probing for the same unknown SSID indicates coordinated infrastructure.",
        "action": "1. Note the SSID name — may appear random or follow a pattern.\n2. Identify all devices probing for it.\n3. Check if any are WiFi 6 capable.\n4. Monitor for a hidden AP to appear with that SSID.\n5. Cross-reference with MAC fingerprint clusters.",
    },
    "UNASSOCIATED_DATA": {
        "title": "Unassociated Data Relay Device",
        "icon": "🟠",
        "summary": "A device is sending data frames without ever associating to any known access point.",
        "what_it_means": "Normal WiFi devices associate to an AP before sending data. A device that skips this step may be a relay node in a rogue mesh, operating in ad-hoc or WDS mode.",
        "action": "1. Identify the device's vendor and hardware via MAC lookup.\n2. Check if it appears in any chain or mesh detection alerts.\n3. Locate physically using signal strength.\n4. Capture its traffic for analysis.",
    },
    "GTK_ABUSE": {
        "title": "GTK Abuse — Client Isolation Bypass",
        "icon": "🔴",
        "summary": "A device is using the shared Group Temporal Key (GTK) to send broadcast-encrypted frames bypassing AP-side client isolation.",
        "what_it_means": "802.11 does not cryptographically bind a client's MAC, encryption keys, and IP address. An authenticated attacker can craft GTK-encrypted frames with broadcast destination that never pass through the AP (AirSnitch/NDSS 2026).",
        "action": "1. Compare RSSI values vs. the AP's known signal baseline.\n2. Look for sequence number gaps in the AP's broadcast stream.\n3. Attacker must be an authenticated client — check association list.\n4. Enable 802.11w (MFP) and consider WPA3-SAE.\n5. Start PCAP capture for forensic analysis.",
    },
    "PORT_STEALING": {
        "title": "Port Stealing Attack — CAM Table Poisoning",
        "icon": "🔴",
        "summary": "The same MAC address is appearing on multiple BSSIDs simultaneously with rapid frame bursts.",
        "what_it_means": "The attacker uses a spoofed MAC on a different BSSID (guest vs main, or 2.4GHz vs 5GHz) to redirect another client's traffic via CAM table poisoning.",
        "action": "1. Identify both BSSIDs where the MAC appears.\n2. Compare RSSI values — two different strengths confirm two devices.\n3. Check sequence numbers for interleaved counters.\n4. The real device has the established SN counter pattern.\n5. Block the spoofed MAC on the second BSSID.",
    },
    "GATEWAY_BOUNCE": {
        "title": "Gateway Bounce — Layer 3 Isolation Bypass",
        "icon": "🟠",
        "summary": "Time-correlated frame pairs suggest a client is bouncing traffic through the gateway to reach another isolated client.",
        "what_it_means": "The attacker sends frames to the gateway MAC (passes L2 isolation), but the IP payload targets another local client. The gateway routes it back at Layer 3 (AirSnitch signature: sub-5ms frame pairs).",
        "action": "1. Identify the client sending high-rate traffic to the gateway.\n2. Check if another client is receiving correlated traffic from the gateway.\n3. Enable AP-side 'Proxy ARP' or 'ARP isolation'.\n4. Consider network segmentation with VLANs per client.\n5. Check for unusual ARP requests.",
    },
    "BROADCAST_REFLECTION": {
        "title": "Broadcast Reflection Attack",
        "icon": "🔴",
        "summary": "A client is sending data frames with a broadcast destination address (FF:FF:FF:FF:FF:FF).",
        "what_it_means": "Client isolation exempts broadcast/multicast forwarding (DHCP, ARP, mDNS). Attacker exploits this by sending ToDS=1 frames with broadcast destination, bypassing isolation. Clearest AirSnitch signature — clients rarely send broadcast-destination data at high rates.",
        "action": "1. This has near-zero false positive rate — investigate immediately.\n2. Identify the sending client MAC.\n3. Check if the AP is re-broadcasting (matching FromDS broadcast frames).\n4. The sending client is the attacker — locate physically.\n5. Consider disabling broadcast forwarding on the AP.",
    },
    "MAC_SPOOFING": {
        "title": "MAC Address Spoofing Detected",
        "icon": "🔴",
        "summary": "Two physical devices appear to be transmitting with the same MAC — backward sequence number jumps and RSSI oscillation between two distinct levels.",
        "what_it_means": "The 802.11 sequence number (12-bit, 0-4095) is per-transmitter. Two devices sharing one MAC produce interleaved non-monotonic sequence numbers with frequent jumps. Combined with RSSI jumps >15dBm (different physical positions), this confirms spoofing with near-zero false positives.",
        "action": "1. Compare RSSI values — two levels correspond to two physical locations.\n2. Original device has the established SN counter pattern.\n3. Check which BSSIDs the MAC appears on.\n4. Use directional antenna to locate both transmitters.\n5. Often precedes port stealing or traffic interception attacks.",
    },
    "MESH_BEACON": {
        "title": "Unauthorized 802.11s Mesh Network",
        "icon": "🔴",
        "summary": "An unauthorized device is broadcasting 802.11s mesh beacons or sending mesh-specific action frames.",
        "what_it_means": "802.11s mesh uses distinctive beacon IEs and action frame categories (13/14/15) never in normal infrastructure mode. Hidden mesh with Mesh Configuration present is suspicious.",
        "action": "1. 4-address (WDS) data frames confirm active mesh forwarding.\n2. Mesh action frames reveal routing topology (HWMP PREQ/PREP).\n3. Map all mesh nodes by tracking IE 113/114 across channels.\n4. Hidden mesh ID (length=0) is especially suspicious.\n5. Check if any mesh nodes are WiFi 6 capable.\n6. Locate and remove unauthorized mesh infrastructure.",
    },
    "WIFI_PINEAPPLE": {
        "title": "WiFi Pineapple Detected",
        "icon": "🍍",
        "summary": "A Hak5 WiFi Pineapple or similar karma attack platform was detected.",
        "what_it_means": "Device matches signature of a WiFi Pineapple (Hak5 OUI and/or beaconing many different SSIDs from a single BSSID) for MITM attacks.",
        "action": "1. CRITICAL threat — treat as active attack.\n2. Identify the physical device (check signal strength for proximity).\n3. Alert all personnel to avoid connecting to unknown networks.\n4. If in controlled environment, physically locate and remove.\n5. Document MAC address and SSIDs for incident report.",
    },
    "FLIPPER_WIFI": {
        "title": "Flipper Zero WiFi Activity",
        "icon": "🐬",
        "summary": "An ESP32-based attack tool (likely Flipper Zero) is exhibiting hostile behavior.",
        "what_it_means": "A device with Espressif (ESP32) chipset performing suspicious activity (deauth attacks, beacon flooding) consistent with Flipper Zero WiFi devboard.",
        "action": "1. Check alert details for specific attack indicators.\n2. Monitor for deauth floods targeting your network.\n3. If deauth detected, enable 802.11w (MFP) on APs.\n4. Try to physically locate the device using signal strength.",
    },
    "EVIL_TWIN_TOOL": {
        "title": "Evil Twin Attack Tooling",
        "icon": "👿",
        "summary": "Automated evil twin attack infrastructure detected.",
        "what_it_means": "Evidence of automated evil twin tools (hostapd-mana, wifiphisher): device responding to many probe SSIDs (MANA-style karma), or deauth flood + clone AP on different channel (wifiphisher pattern).",
        "action": "1. CRITICAL threat — active credential harvesting likely.\n2. Alert all users to disconnect from WiFi immediately.\n3. Verify your legitimate AP is still operational.\n4. Physically locate and remove the rogue device.\n5. Check client devices for signs of MITM compromise.",
    },
    "ROGUE_USB_ADAPTER": {
        "title": "Rogue USB WiFi Implant",
        "icon": "🔌",
        "summary": "A possible rogue USB WiFi adapter or O.MG cable was detected.",
        "what_it_means": "Device with Espressif or Realtek chipset at very close range (signal > -30 dBm, physically plugged nearby) sending data but never sending probe requests — consistent with covert USB implants like O.MG cables.",
        "action": "1. Check all USB ports on nearby computers for unknown devices.\n2. Inspect USB cables — some implants look like normal cables.\n3. Use signal strength to triangulate the exact location.\n4. If found, do NOT unplug — photograph and document first.\n5. Escalate to physical security and forensics team.",
    },
    "GEOFENCE_VIOLATION": {
        "title": "Geofence Violation",
        "icon": "📍",
        "summary": "An unauthorized device entered a monitored proximity zone.",
        "what_it_means": "A device was detected within a geofence zone not in the authorized list. Zone classification is based on RSSI-estimated distance.",
        "action": "1. Check the alert details for the zone name and policy.\n2. Verify the device identity and whether it should be authorized.\n3. If legitimate, add the device identity to the geofence allow list.\n4. If unauthorized, investigate the device's purpose and location.",
    },
    "DEAUTH_TOOL": {
        "title": "Deauthentication Tool Active",
        "icon": "⚡",
        "summary": "A dedicated deauthentication attack tool is flooding the airspace.",
        "what_it_means": "A device is sending a high volume of deauthentication frames (broadcast or targeted), consistent with tools like ESP8266 Deauther, aireplay-ng, or MDK3/MDK4.",
        "action": "1. CRITICAL threat — active denial of service.\n2. Enable 802.11w (MFP/PMF) on all APs.\n3. Identify the source MAC and use signal strength to locate.\n4. Check if this is a precursor to an evil twin attack.\n5. Consider activating countermeasures if available.",
    },
    "BEHAVIORAL_ANOMALY": {
        "title": "Behavioral Anomaly",
        "icon": "🔍",
        "summary": "A device is exhibiting suspicious temporal behavior patterns.",
        "what_it_means": "Behavioral engine detected anomalies: CASING (repeated visits at same time — possible surveillance), LOITERING (sustained probe presence without data), PROBE_CADENCE_ANOMALY (sudden timing change), ERRATIC_RSSI (rapid fluctuations), or SHADOW_NETWORK (acting as AP and client simultaneously).",
        "action": "1. Check alert details for the specific signature triggered.\n2. Cross-reference with the device's identity and MAC history.\n3. For CASING/LOITERING: physically locate the device.\n4. For SHADOW_NETWORK: investigate for rogue AP or mobile hotspot.\n5. For CADENCE shifts: check if device firmware was updated.",
    },
    "AGENT_FINDING": {
        "title": "AI Agent Finding",
        "icon": "🤖",
        "summary": "The AI analyst identified a pattern worth investigating.",
        "what_it_means": "The Aegis Analyst (LLM-based) reviewed the RF environment and flagged something the rule-based engine may not catch — subtle pattern, unusual device combination, or timing correlation.",
        "action": "1. Open the Analyst panel to review the full analysis.\n2. Investigate the flagged device(s).\n3. Use your judgment — AI findings are advisory, not definitive.",
    },
    "CREDENTIAL_LEAKED": {
        "title": "Compromised WiFi Credentials Detected",
        "icon": "🔴",
        "summary": "This network's WiFi password (PSK) appears in a public breach database.",
        "what_it_means": "The password for this network has been compromised and is publicly available. Attackers can connect, intercept traffic, or pivot. Identified via wpa-sec database using privacy-preserving k-anonymity lookups.",
        "action": "1. Change the network's WiFi password immediately.\n2. Use a strong, unique passphrase (15+ characters).\n3. Consider migrating to WPA3-SAE.\n4. Audit devices that may have stored the old credential.",
    },
}

_DEFAULT = {
    "title": "Unknown Alert",
    "icon": "⚪",
    "summary": "An unrecognized anomaly was detected.",
    "what_it_means": "Check the raw alert details for more information.",
    "action": "Investigate the device and report to your security team.",
}


def get_alert_info(anomaly_type: str) -> dict:
    """Get human-readable info for an alert type."""
    return ALERT_INFO.get(anomaly_type, _DEFAULT)


class AlertRecordWriter:
    """Lightweight persistence layer for alert records."""

    def ensure_table(self):
        """No-op — alerts table is managed by database.py."""
        pass


alert_records = AlertRecordWriter()


def format_alert_plain(alert) -> dict:
    """Format an AlertRecord into a human-readable dict."""
    info = get_alert_info(alert.anomaly_type)
    return {
        "timestamp": alert.timestamp,
        "bssid": alert.bssid,
        "code": alert.anomaly_type,
        "severity": alert.severity,
        "raw_details": alert.details,
        "icon": info["icon"],
        "title": info["title"],
        "summary": info["summary"],
        "what_it_means": info.get("what_it_means", ""),
        "action": info.get("action", ""),
    }
