"""
Aegis-6 Human-Readable Alert Descriptions (#8)
Translates technical anomaly codes into plain English with
actionable guidance for operators.
"""

ALERT_INFO = {
    "EVIL_TWIN": {
        "title": "Evil Twin Access Point Detected",
        "icon": "🔴",
        "summary": (
            "A rogue access point is impersonating a known network. "
            "It has the same name (SSID) but a different hardware address "
            "or weaker security settings."
        ),
        "what_it_means": (
            "An attacker may have set up a fake access point to lure "
            "users into connecting. Once connected, the attacker can "
            "intercept all network traffic, steal credentials, and "
            "inject malicious content."
        ),
        "action": (
            "1. Identify the physical location of the rogue AP using signal strength.\n"
            "2. Alert users on the legitimate network.\n"
            "3. Consider enabling countermeasures to disrupt the rogue AP.\n"
            "4. Document the BSSID for incident response."
        ),
    },
    "DEAUTH_FLOOD": {
        "title": "Deauthentication Flood Attack",
        "icon": "🔴",
        "summary": (
            "A high volume of disconnect (deauthentication) frames is being "
            "sent, which forces devices off the network."
        ),
        "what_it_means": (
            "This is typically the first stage of a more complex attack. "
            "Attackers use deauth floods to disconnect clients so they "
            "reconnect to a rogue AP (evil twin), or to capture WPA "
            "handshakes for offline cracking."
        ),
        "action": (
            "1. Check for an evil twin AP on the same or adjacent channel.\n"
            "2. Identify the source device — it may be spoofing the AP's address.\n"
            "3. If the network uses 802.11w (MFP), clients should be protected.\n"
            "4. Enable countermeasures if authorized."
        ),
    },
    "KARMA_ATTACK": {
        "title": "Karma/MANA Rogue AP Detected",
        "icon": "🔴",
        "summary": (
            "An access point is responding to probe requests for many "
            "different network names, pretending to be whatever network "
            "nearby devices are looking for."
        ),
        "what_it_means": (
            "This is a sophisticated man-in-the-middle tool (like WiFi "
            "Pineapple). It tricks devices into auto-connecting by "
            "impersonating any saved network. All traffic through it "
            "is interceptable."
        ),
        "action": (
            "1. Locate the device physically — it's likely within 50-100ft.\n"
            "2. Note all SSIDs it's responding to.\n"
            "3. Alert all personnel to forget saved open networks.\n"
            "4. Enable countermeasures to disrupt the rogue AP."
        ),
    },
    "PMKID_HARVEST": {
        "title": "PMKID Credential Harvesting",
        "icon": "🟠",
        "summary": (
            "Multiple key exchange attempts detected targeting an access "
            "point, likely attempting to capture a PMKID hash for offline "
            "password cracking."
        ),
        "what_it_means": (
            "An attacker is trying to extract the PMKID from the AP's "
            "first EAPOL message. Unlike traditional handshake capture, "
            "this doesn't require a connected client. The PMKID can be "
            "cracked offline to recover the WiFi password."
        ),
        "action": (
            "1. Ensure the target AP uses a strong, long passphrase (15+ chars).\n"
            "2. Consider migrating to WPA3-SAE which is resistant to this attack.\n"
            "3. Document the attacking device's MAC address."
        ),
    },
    "VOLUME_EXFIL": {
        "title": "Possible Data Exfiltration — High Volume",
        "icon": "🟠",
        "summary": (
            "An unusually large amount of data is being transmitted by a "
            "device in a short time window."
        ),
        "what_it_means": (
            "This could indicate a compromised device uploading stolen data, "
            "or a rogue device acting as a relay. However, it could also be "
            "legitimate — large file transfers, video calls, or cloud backups "
            "can trigger this."
        ),
        "action": (
            "1. Identify the device and check if the traffic is expected.\n"
            "2. Check what AP it's connected to.\n"
            "3. If unexpected, investigate the device physically.\n"
            "4. Cross-reference with chain detection alerts."
        ),
    },
    "BURST_EXFIL": {
        "title": "Possible Data Exfiltration — Burst Pattern",
        "icon": "🟠",
        "summary": (
            "A device is transmitting data in rapid bursts — a pattern "
            "commonly associated with automated data exfiltration tools."
        ),
        "what_it_means": (
            "Exfiltration malware often sends data in short, intense bursts "
            "to minimize detection window. This pattern is distinct from "
            "normal browsing or streaming."
        ),
        "action": (
            "1. Identify the device and verify its purpose.\n"
            "2. Check the burst timing against other devices (chain detection).\n"
            "3. Capture traffic with PCAP for forensic analysis."
        ),
    },
    "REGULAR_TIMING_EXFIL": {
        "title": "Possible Data Exfiltration — Machine Timing",
        "icon": "🟠",
        "summary": (
            "A device is transmitting at extremely regular intervals — "
            "characteristic of automated/scripted activity rather than "
            "human-generated traffic."
        ),
        "what_it_means": (
            "Human network usage has natural variation in timing. When "
            "transmissions are metronomically regular, it suggests an "
            "automated process — potentially malware beaconing or "
            "scheduled data exfiltration."
        ),
        "action": (
            "1. Identify the device — could be an IoT sensor (benign) or malware.\n"
            "2. Check the interval and data volume.\n"
            "3. Compare against known IoT devices in the environment."
        ),
    },
    "CHAIN_EXFIL_MULTI_HOP": {
        "title": "Multi-Device Exfiltration Chain Detected",
        "icon": "🔴",
        "summary": (
            "Multiple devices appear to be coordinating to relay data — "
            "when one transmits, another transmits shortly after with "
            "correlated timing."
        ),
        "what_it_means": (
            "This is a sophisticated exfiltration technique where data "
            "is passed through a chain of devices to avoid direct "
            "communication between the compromised source and the "
            "attacker's exit point. Each hop adds distance and obfuscation."
        ),
        "action": (
            "1. Map all devices in the chain and their physical locations.\n"
            "2. Check if any device is in an unusual location.\n"
            "3. Start PCAP capture on the suspected exit device.\n"
            "4. Consider isolating suspected devices from the network."
        ),
    },
    "P2P_RELAY_CHAIN": {
        "title": "WiFi Direct Relay Chain Detected",
        "icon": "🔴",
        "summary": (
            "Multiple devices are communicating via WiFi Direct (peer-to-peer) "
            "in a chain pattern, bypassing the corporate access point entirely."
        ),
        "what_it_means": (
            "WiFi Direct allows devices to communicate without an AP. "
            "A chain of P2P connections can create a covert data path "
            "that traditional network monitoring won't see."
        ),
        "action": (
            "1. Identify all devices in the chain.\n"
            "2. WiFi Direct uses action frames for setup — check timestamps.\n"
            "3. Physically locate end-of-chain devices (likely near exits)."
        ),
    },
    "DISTRIBUTED_BURST": {
        "title": "Distributed Data Burst Detected",
        "icon": "🟠",
        "summary": (
            "Multiple devices simultaneously transmitted large amounts "
            "of data, suggesting coordinated activity."
        ),
        "what_it_means": (
            "Data may be split across multiple devices to stay below "
            "individual detection thresholds. Each device sends a piece, "
            "and they reassemble at the destination."
        ),
        "action": (
            "1. Check if the devices are associated with the same AP.\n"
            "2. Note the aggregate volume — it may exceed what any single device sent.\n"
            "3. Cross-reference with chain detection for relay patterns."
        ),
    },
    "SIGNAL_ANOMALY": {
        "title": "Signal Strength Anomaly",
        "icon": "🟡",
        "summary": (
            "A device's signal strength changed dramatically, which could "
            "indicate it was physically moved, replaced, or is being spoofed."
        ),
        "what_it_means": (
            "If an AP suddenly gets 20+ dBm stronger or weaker without "
            "physical changes, it may have been replaced by a rogue device "
            "at a different location."
        ),
        "action": (
            "1. Verify the AP is still in its expected location.\n"
            "2. Check if the BSSID has changed SSIDs or security settings.\n"
            "3. Compare against baseline if available."
        ),
    },
    "BSS_COLOR_COLLISION": {
        "title": "BSS Color Collision",
        "icon": "🟡",
        "summary": (
            "Two access points are using the same WiFi 6 BSS color, "
            "which may indicate misconfiguration or spoofing."
        ),
        "what_it_means": (
            "BSS color is a WiFi 6 feature for spatial reuse. Collisions "
            "are normally avoided automatically. If two unrelated APs share "
            "a color, one may be spoofing the other's configuration."
        ),
        "action": "Verify both APs are legitimate and from the same network.",
    },
    "TWT_ANOMALY": {
        "title": "Suspicious Target Wake Time Configuration",
        "icon": "🟡",
        "summary": (
            "An access point has an unusual TWT (Target Wake Time) configuration "
            "that could be used for covert scheduling of data transfers."
        ),
        "what_it_means": (
            "TWT is a WiFi 6 power-saving feature. Unusual configurations "
            "might be used to synchronize covert device wake/transmit cycles."
        ),
        "action": "Investigate the AP and check if TWT settings match expected policy.",
    },
    "NO_MFP": {
        "title": "No Management Frame Protection",
        "icon": "ℹ️",
        "summary": (
            "This access point doesn't use 802.11w Management Frame Protection, "
            "making it vulnerable to deauthentication attacks."
        ),
        "what_it_means": (
            "Without MFP, any attacker can forge deauthentication frames and "
            "disconnect clients from this AP. MFP is required for WPA3 and "
            "recommended for all WPA2 networks."
        ),
        "action": "Recommend enabling 802.11w (PMF) on this access point.",
    },
    "P2P_ACTION": {
        "title": "WiFi Direct Activity",
        "icon": "ℹ️",
        "summary": "A device is using WiFi Direct (peer-to-peer) communication.",
        "what_it_means": (
            "WiFi Direct is used by AirDrop, Nearby Share, printers, and "
            "other devices. This is often benign but should be tracked "
            "in secure environments."
        ),
        "action": "Monitor for P2P chain patterns. Individual P2P is usually normal.",
    },
    "BASELINE_NEW_DEVICE": {
        "title": "New Device (Not in Baseline)",
        "icon": "🟠",
        "summary": "A device was detected that wasn't present in the saved baseline scan.",
        "what_it_means": (
            "This device is new since the last baseline was taken. It could be "
            "a legitimate addition or an unauthorized device."
        ),
        "action": "Verify the device is authorized and add to baseline if legitimate.",
    },
    "BASELINE_MISSING_DEVICE": {
        "title": "Missing Device (Was in Baseline)",
        "icon": "🟡",
        "summary": "A device from the baseline is no longer detected.",
        "what_it_means": (
            "This could mean the device was removed, is powered off, or was "
            "replaced with a rogue device using a different BSSID."
        ),
        "action": "Verify the device is still physically present and operational.",
    },
    "BASELINE_CHANGED_SECURITY": {
        "title": "Security Configuration Changed",
        "icon": "🟠",
        "summary": "A device's security settings have changed since the baseline.",
        "what_it_means": (
            "This could indicate a configuration change by IT, or an attacker "
            "replaced/compromised the AP with weaker security."
        ),
        "action": "Verify with IT if the change was intentional.",
    },
    "ROGUE_MESH": {
        "title": "🔴 Rogue WiFi 6 Mesh Network Detected",
        "icon": "🔴",
        "summary": (
            "Multiple indicators converge to suggest a hidden WiFi 6 mesh "
            "network is operating in the area — devices with hidden SSIDs, "
            "HE capabilities, correlated timing, and no association to known APs."
        ),
        "what_it_means": (
            "A set of rogue devices appears to be running a covert mesh network "
            "using WiFi 6 features. They communicate via hidden SSIDs and may use "
            "WDS/4-address frames or WiFi Direct to relay data between each other. "
            "This is a sophisticated exfiltration or surveillance infrastructure."
        ),
        "action": (
            "1. IMMEDIATE: Map all devices in the mesh using signal strength triangulation.\n"
            "2. Start PCAP capture on the channels where mesh devices operate.\n"
            "3. Use directional antenna to locate physical devices.\n"
            "4. Check for WDS/4-addr frames to map the mesh topology.\n"
            "5. Cross-reference MAC fingerprint clusters to identify device hardware.\n"
            "6. Consider enabling countermeasures to disrupt the mesh.\n"
            "7. Preserve evidence for incident response."
        ),
    },
    "SHARED_PROBE_SSID": {
        "title": "Mesh Discovery Probing Detected",
        "icon": "🟠",
        "summary": (
            "Multiple devices are probing for the same SSID that no access "
            "point broadcasts — they may be searching for each other."
        ),
        "what_it_means": (
            "When rogue mesh devices boot up, they probe for their shared "
            "hidden SSID to find peers. Seeing 3+ devices probe for the same "
            "unknown SSID is a strong indicator of coordinated infrastructure."
        ),
        "action": (
            "1. Note the SSID name — it may appear random or follow a pattern.\n"
            "2. Identify all devices probing for it.\n"
            "3. Check if any of them are WiFi 6 capable.\n"
            "4. Monitor for a hidden AP to appear with that SSID.\n"
            "5. Cross-reference with MAC fingerprint clusters."
        ),
    },
    "UNASSOCIATED_DATA": {
        "title": "Unassociated Data Relay Device",
        "icon": "🟠",
        "summary": (
            "A device is sending data frames without ever associating to "
            "any known access point in the area."
        ),
        "what_it_means": (
            "Normal WiFi devices associate to an AP before sending data. "
            "A device that skips this step may be a relay node in a rogue "
            "mesh, operating in ad-hoc or WDS mode to forward traffic "
            "between other rogue devices."
        ),
        "action": (
            "1. Identify the device's vendor and hardware via MAC lookup.\n"
            "2. Check if it appears in any chain or mesh detection alerts.\n"
            "3. Locate physically using signal strength.\n"
            "4. Capture its traffic for analysis."
        ),
    },
    "AGENT_FINDING": {
        "title": "AI Agent Finding",
        "icon": "🤖",
        "summary": "The AI analyst identified a pattern worth investigating.",
        "what_it_means": (
            "The Aegis Analyst (LLM-based) reviewed the current RF environment "
            "and flagged something that the rule-based engine may not catch. "
            "This could be a subtle pattern, unusual device combination, or "
            "timing correlation."
        ),
        "action": (
            "1. Open the Analyst panel to review the full analysis.\n"
            "2. Investigate the flagged device(s).\n"
            "3. Use your judgment — AI findings are advisory, not definitive."
        ),
    },
}

# Fallback for unknown types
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