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
    # ── AirSnitch Client Isolation Bypass Attacks ───────────────
    "GTK_ABUSE": {
        "title": "GTK Abuse — Client Isolation Bypass",
        "icon": "🔴",
        "summary": (
            "A device is using the shared Group Temporal Key (GTK) to send "
            "broadcast-encrypted frames that bypass AP-side client isolation, "
            "delivering unicast payloads directly to victims over the air."
        ),
        "what_it_means": (
            "802.11 does not cryptographically bind a client's MAC, encryption "
            "keys, and IP address. An authenticated attacker can craft GTK-encrypted "
            "frames (Key ID 1/2) with FromDS=1 and a broadcast destination that "
            "never pass through the AP — so client isolation never fires. This "
            "enables ARP spoofing, DNS hijacking, and traffic interception between "
            "isolated clients (AirSnitch/NDSS 2026)."
        ),
        "action": (
            "1. Check the RSSI of suspected frames vs. the AP's known signal baseline.\n"
            "2. Look for sequence number gaps in the AP's broadcast SN stream.\n"
            "3. The attacker must be an authenticated client — check association list.\n"
            "4. Enable 802.11w (MFP) and consider WPA3-SAE to limit exposure.\n"
            "5. Start PCAP capture for forensic analysis."
        ),
    },
    "PORT_STEALING": {
        "title": "Port Stealing Attack — CAM Table Poisoning",
        "icon": "🔴",
        "summary": (
            "The same MAC address is appearing on multiple BSSIDs simultaneously, "
            "with rapid frame bursts suggesting CAM table poisoning to redirect "
            "another client's traffic."
        ),
        "what_it_means": (
            "The attacker connects to a different BSSID (e.g., guest vs main, or "
            "2.4GHz vs 5GHz) using a spoofed MAC — either the victim's or the "
            "gateway's. The AP's internal bridge updates its CAM table, redirecting "
            "the victim's downlink traffic to the attacker. The attacker must send "
            "rapid frames (50-200+/s) to maintain the CAM association."
        ),
        "action": (
            "1. Identify both BSSIDs where the MAC appears.\n"
            "2. Compare RSSI values — two different signal strengths confirm two devices.\n"
            "3. Check sequence numbers for interleaved counters.\n"
            "4. The real device can be identified by its established SN counter pattern.\n"
            "5. Block the spoofed MAC on the second BSSID."
        ),
    },
    "GATEWAY_BOUNCE": {
        "title": "Gateway Bounce — Layer 3 Isolation Bypass",
        "icon": "🟠",
        "summary": (
            "Time-correlated frame pairs suggest a client is bouncing traffic "
            "through the gateway to reach another isolated client at Layer 3."
        ),
        "what_it_means": (
            "The attacker sends frames addressed to the gateway MAC (which passes "
            "the AP's L2 client isolation check), but the encrypted IP payload "
            "targets another local client. The gateway routes the packet back to "
            "the victim at Layer 3. This produces sub-5ms correlated ToDS/FromDS "
            "frame pairs between the attacker, gateway, and victim."
        ),
        "action": (
            "1. Identify the client sending high-rate traffic to the gateway.\n"
            "2. Check if another client is receiving correlated traffic from the gateway.\n"
            "3. Enable AP-side 'Proxy ARP' or 'ARP isolation' to prevent local routing.\n"
            "4. Consider network segmentation with VLANs per client.\n"
            "5. This attack requires gateway ARP cache knowledge — check for unusual ARP requests."
        ),
    },
    "BROADCAST_REFLECTION": {
        "title": "Broadcast Reflection Attack",
        "icon": "🔴",
        "summary": (
            "A client is sending data frames with a broadcast destination address "
            "(addr3=FF:FF:FF:FF:FF:FF), which the AP re-broadcasts to all clients "
            "via GTK encryption — bypassing client isolation."
        ),
        "what_it_means": (
            "Client isolation typically exempts broadcast/multicast forwarding "
            "(needed for DHCP, ARP, mDNS). The attacker exploits this by sending "
            "ToDS=1 frames with addr3=broadcast. The AP re-broadcasts them to all "
            "associated clients. This is the clearest AirSnitch attack signature — "
            "clients almost never send broadcast-destination data frames at high rates."
        ),
        "action": (
            "1. This has a near-zero false positive rate — investigate immediately.\n"
            "2. Identify the sending client MAC.\n"
            "3. Check if the AP is re-broadcasting (look for matching FromDS broadcast frames).\n"
            "4. The sending client is the attacker — locate physically.\n"
            "5. Consider disabling broadcast forwarding on the AP if operationally feasible."
        ),
    },
    "MAC_SPOOFING": {
        "title": "MAC Address Spoofing Detected",
        "icon": "🔴",
        "summary": (
            "Two physical devices appear to be transmitting with the same MAC "
            "address, as indicated by sequence number backward jumps and RSSI "
            "oscillation between two distinct signal levels."
        ),
        "what_it_means": (
            "The 802.11 sequence number is a 12-bit counter (0-4095) maintained "
            "by the transmitter's firmware. Two devices sharing one MAC produce "
            "interleaved, non-monotonic sequence numbers with frequent backward "
            "jumps. Combined with RSSI jumps >15dBm (indicating different physical "
            "positions), this confirms MAC spoofing with near-zero false positive rates."
        ),
        "action": (
            "1. Compare RSSI values — the two signal levels correspond to two physical locations.\n"
            "2. The original device has the established SN counter pattern.\n"
            "3. Check which BSSIDs the MAC appears on.\n"
            "4. Use directional antenna to locate both transmitters.\n"
            "5. This often precedes port stealing or traffic interception attacks."
        ),
    },
    "MESH_BEACON": {
        "title": "Unauthorized 802.11s Mesh Network",
        "icon": "🔴",
        "summary": (
            "An unauthorized device is broadcasting 802.11s mesh beacons "
            "(Mesh Configuration IE 113 / Mesh ID IE 114) or sending mesh-specific "
            "action frames (HWMP path selection, mesh peering)."
        ),
        "what_it_means": (
            "802.11s mesh networks use distinctive beacon IEs and action frame "
            "categories (13/14/15) that are never present in normal infrastructure "
            "mode. A hidden mesh (Mesh ID length = 0) with Mesh Configuration "
            "still present is especially suspicious. This indicates an unauthorized "
            "mesh network that could be used for covert data relay."
        ),
        "action": (
            "1. 4-address (WDS) data frames confirm active mesh data forwarding.\n"
            "2. Mesh action frames reveal the mesh routing topology (HWMP PREQ/PREP).\n"
            "3. Map all mesh nodes by tracking IE 113/114 across channels.\n"
            "4. Hidden mesh ID (length=0) is especially suspicious.\n"
            "5. Check if any mesh nodes are WiFi 6 capable (cross-reference with ROGUE_MESH rule).\n"
            "6. Locate and remove unauthorized mesh infrastructure."
        ),
    },
    "WIFI_PINEAPPLE": {
        "title": "WiFi Pineapple Detected",
        "icon": "🍍",
        "summary": "A Hak5 WiFi Pineapple or similar karma attack platform was detected.",
        "what_it_means": (
            "A device matching the signature of a WiFi Pineapple was detected. "
            "These devices impersonate legitimate networks (karma/PineAP mode) "
            "to trick clients into connecting, enabling man-in-the-middle attacks. "
            "Detection is based on Hak5 OUI and/or beaconing many different SSIDs "
            "from a single BSSID."
        ),
        "action": (
            "1. This is a CRITICAL threat — treat as active attack.\n"
            "2. Identify the physical device (check signal strength for proximity).\n"
            "3. Alert all personnel to avoid connecting to unknown networks.\n"
            "4. If in a controlled environment, physically locate and remove the device.\n"
            "5. Document MAC address and SSIDs for incident report."
        ),
    },
    "FLIPPER_WIFI": {
        "title": "Flipper Zero WiFi Activity",
        "icon": "🐬",
        "summary": "An ESP32-based attack tool (likely Flipper Zero) is exhibiting hostile behavior.",
        "what_it_means": (
            "A device with an Espressif (ESP32) chipset was detected performing "
            "suspicious activity such as deauthentication attacks or beacon flooding. "
            "This is consistent with Flipper Zero WiFi devboard or similar ESP32-based "
            "attack tools. Note: ESP32 OUI alone is not flagged — behavioral indicators "
            "must also be present."
        ),
        "action": (
            "1. Check the alert details for specific attack indicators.\n"
            "2. Monitor for deauth floods targeting your network.\n"
            "3. If deauth detected, enable 802.11w (MFP) on your APs.\n"
            "4. Try to physically locate the device using signal strength."
        ),
    },
    "EVIL_TWIN_TOOL": {
        "title": "Evil Twin Attack Tooling",
        "icon": "👿",
        "summary": "Automated evil twin attack infrastructure was detected.",
        "what_it_means": (
            "Evidence of automated evil twin attack tooling such as hostapd-mana "
            "or wifiphisher was detected. This may include: a device responding to "
            "many different probe SSIDs (MANA-style karma), or a deauth flood "
            "followed by a clone AP appearing on a different channel (wifiphisher pattern)."
        ),
        "action": (
            "1. This is a CRITICAL threat — active credential harvesting likely.\n"
            "2. Alert all users to disconnect from WiFi immediately.\n"
            "3. Verify your legitimate AP is still operational.\n"
            "4. Physically locate and remove the rogue device.\n"
            "5. Check client devices for signs of MitM compromise."
        ),
    },
    "ROGUE_USB_ADAPTER": {
        "title": "Rogue USB WiFi Implant",
        "icon": "🔌",
        "summary": "A possible rogue USB WiFi adapter or O.MG cable was detected.",
        "what_it_means": (
            "A device with an Espressif or Realtek chipset was detected at very "
            "close range (signal > -30 dBm, implying it is physically plugged in "
            "nearby) that is sending data frames but was never seen sending probe "
            "requests. This pattern is consistent with covert USB WiFi implants "
            "such as O.MG cables designed for data exfiltration."
        ),
        "action": (
            "1. Check all USB ports on nearby computers for unknown devices.\n"
            "2. Inspect USB cables — some implants look like normal cables.\n"
            "3. Use signal strength to triangulate the exact location.\n"
            "4. If found, do NOT unplug — photograph and document first.\n"
            "5. Escalate to physical security and forensics team."
        ),
    },
    "GEOFENCE_VIOLATION": {
        "title": "Geofence Violation",
        "icon": "📍",
        "summary": "An unauthorized device entered a monitored proximity zone.",
        "what_it_means": (
            "A device was detected within a proximity zone that has a geofence "
            "policy configured. The device is not in the list of authorized "
            "identities for this zone. Zone classification is based on "
            "RSSI-estimated distance (approximate)."
        ),
        "action": (
            "1. Check the alert details for the zone name and policy.\n"
            "2. Verify the device identity and whether it should be authorized.\n"
            "3. If legitimate, add the device identity to the geofence allow list.\n"
            "4. If unauthorized, investigate the device's purpose and location."
        ),
    },
    "DEAUTH_TOOL": {
        "title": "Deauthentication Tool Active",
        "icon": "⚡",
        "summary": "A dedicated deauthentication attack tool is flooding the airspace.",
        "what_it_means": (
            "A device is sending a high volume of deauthentication frames, either "
            "to broadcast (affecting all clients) or targeting multiple specific "
            "victims. This is consistent with dedicated deauth tools like ESP8266 "
            "Deauther, aireplay-ng, or MDK3/MDK4."
        ),
        "action": (
            "1. This is a CRITICAL threat — active denial of service.\n"
            "2. Enable 802.11w (MFP/PMF) on all APs to mitigate.\n"
            "3. Identify the source MAC and use signal strength to locate.\n"
            "4. Check if this is a precursor to an evil twin attack.\n"
            "5. Consider activating countermeasures if available."
        ),
    },
    "BEHAVIORAL_ANOMALY": {
        "title": "Behavioral Anomaly",
        "icon": "🔍",
        "summary": "A device is exhibiting suspicious temporal behavior patterns.",
        "what_it_means": (
            "The behavioral engine detected one or more anomalous patterns: "
            "CASING (repeated visits at the same time of day — possible surveillance), "
            "LOITERING (sustained probe presence without data activity), "
            "PROBE_CADENCE_ANOMALY (sudden change in probe timing — tool swap or mode change), "
            "ERRATIC_RSSI (rapid signal fluctuations suggesting movement or manipulation), "
            "or SHADOW_NETWORK (device acting as both AP and client simultaneously)."
        ),
        "action": (
            "1. Check the alert details for the specific signature triggered.\n"
            "2. Cross-reference with the device's identity and MAC history.\n"
            "3. For CASING/LOITERING: physically locate the device if possible.\n"
            "4. For SHADOW_NETWORK: investigate for rogue AP or mobile hotspot.\n"
            "5. For CADENCE shifts: check if device firmware was recently updated."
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
    "CREDENTIAL_LEAKED": {
        "title": "Compromised WiFi Credentials Detected",
        "icon": "🔴",
        "summary": (
            "This network's WiFi password (PSK) appears in a public breach "
            "database. Anyone with the leaked credential can connect."
        ),
        "what_it_means": (
            "The password for this network has been compromised and is publicly "
            "available. Attackers can connect to the network, intercept traffic, "
            "or use it as a pivot point. The credential was identified via the "
            "wpa-sec database using privacy-preserving k-anonymity lookups."
        ),
        "action": (
            "1. Change the network's WiFi password immediately.\n"
            "2. Use a strong, unique passphrase (15+ characters).\n"
            "3. Consider migrating to WPA3-SAE for stronger key exchange.\n"
            "4. Audit devices that may have stored the old credential."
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


class AlertRecordWriter:
    """Lightweight persistence layer for alert records.

    ensure_table() is a no-op because the alerts table is already
    created by database.py schema init and batch-written by
    db_batch_writer.  This singleton exists so engine_init's gap
    initialization sequence has something to call.
    """

    def ensure_table(self):
        """No-op — alerts table is managed by database.py."""
        pass


# Module-level singleton (matches alert_dedup / alert_escalator pattern)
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
