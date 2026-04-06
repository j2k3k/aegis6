# ADR-001 Implementation Review: Tech Debt, Security, and False-Positive Analysis

## Part 1: Tech Debt Review — Function Interaction Map

### Enhancement 1: Confidence-Weighted Edges

**Data flow (existing → changed):**

```
[WiFi Sniffer] → TransmitEvent → correlation.add_event()
  → correlation._analyze()
    → cosine similarity → correlations[(a,b)] = float   ← ALREADY COMPUTED
    → _compute_relay_score() → relay_score float         ← ALREADY COMPUTED
    → _report_chain(devices, avg_corr, "MULTI_HOP")
      → state.detected_chains.append({
          "devices": [...],
          "correlation_score": score,    ← ALREADY HERE
          "first_detected": now,
        })
      → state.emit_alert("CHAIN_EXFIL_MULTI_HOP", ...)
        details = f"Corr:{score:.2f} Hops:{len(devices)}"  ← score in string only

[Relay detection]
  → state.emit_alert("CROSS_CHANNEL_RELAY", ...)
    details = f"corr={corr:.2f}, score={relay_score:.2f}"   ← score in string only
```

**What talks to what TODAY:**

| Producer | Data | Consumer | Problem |
|----------|------|----------|---------|
| `correlation._analyze()` | `correlations[(a,b)]` float | `_report_chain()` | ✅ Score forwarded as avg_corr |
| `_report_chain()` | `state.detected_chains` | `mesh_viz._build_topology()` | ⚠️ `correlation_score` present but NOT read into edge dict |
| `_report_chain()` | `state.chain_candidates[key]` | `risk_scoring._score_chain_involvement()` | ⚠️ Reads `cand.correlation_score` but only for display string, not weighting |
| `detection/mesh.py` | OUI cluster alerts | `mesh_viz.mesh_viz_topology()` | ❌ No confidence — binary "cluster" edge |
| `detection/mesh.py` | 802.11s beacon | `mesh_viz.mesh_viz_topology()` | ❌ No confidence field |

**Changes needed (precise function-level):**

1. **`web/mesh_viz.py` line 158-161** — `mesh_viz_topology()` timing_chain edge builder:
   ```python
   # BEFORE:
   edges.append({
       "source": devices[i], "target": devices[i+1],
       "type": "timing_chain", "label": f"r={corr:.2f}",
   })
   # AFTER:
   edges.append({
       "source": devices[i], "target": devices[i+1],
       "type": "timing_chain", "label": f"r={corr:.2f}",
       "confidence": round(corr, 3),
   })
   ```

2. **`web/mesh_viz.py` line 117** — OUI cluster edge builder:
   ```python
   # AFTER:
   known_mesh = cluster.get("known_mesh", False)
   edges.append({
       "source": macs[i], "target": macs[j],
       "type": "oui_cluster", "label": f"OUI {oui}",
       "confidence": 0.8 if known_mesh else 0.6,
   })
   ```

3. **`web/mesh_viz.py` line 129-132** — sustained_flow edge builder:
   ```python
   # Add confidence based on frame rate
   edges.append({
       ...,
       "confidence": round(min(1.0, rate / 50.0), 3),
   })
   ```

4. **`web/mesh_viz.py` line 145-148** — fingerprint_cluster edge builder:
   ```python
   edges.append({
       ...,
       "confidence": 0.7,
   })
   ```

5. **No changes to `engines/correlation.py`** — `state.detected_chains` already includes `correlation_score`. The mesh_viz just needs to read it.

6. **No changes to `detection/mesh.py`** — OUI cluster `known_mesh` flag is already in state. The mesh_viz just needs to use it.

**Tech debt identified:**
- `_report_chain()` embeds correlation score in a format string for alert details (`f"Corr:{score:.2f}"`) instead of structured data. We should NOT change this (alert format is consumed by alert lifecycle), but the structured `state.detected_chains` dict already has it properly.
- Duplicate `_find_chains()` implementations in `CorrelationEngine` (line 198) and `P2PChainDetector` (line 426) — identical code. Not blocking, but worth noting.

---

### Enhancement 2: Gateway Node Scoring

**Data flow:**

```
[mesh_viz_topology()] builds nodes dict
  → Each node has: signal_dbm, indicators, authorized, he_capable, etc.
  → Edges built from state trackers
  → NEW: After nodes+edges built, compute gateway_score per cluster
  → Return in JSON response
```

**What we need from existing state (all already available in the topology builder's `state.lock` block):**

| Data | Source | Used for |
|------|--------|----------|
| Edge count per node | `edges` list (just built) | Connectivity ratio |
| Signal strength | `node["signal_dbm"]` (already in node dict) | Signal rank |
| Is AP | `state.device_history[mac]` — check for beacon frames | AP status |
| Channels seen | `state.device_history[mac].channels_seen` | Channel diversity |
| ESP-Mesh-Lite layer | `state.mesh_lite_nodes[mac].get("layer")` | Override heuristic |

**New function (added to `web/mesh_viz.py`):**

```python
def _compute_gateway_scores(nodes, edges):
    """Score nodes within each connected cluster to identify gateways.
    Returns dict of {node_id: {"gateway_score": float, "role": str}}."""

    # Build adjacency from edges
    adj = defaultdict(set)
    for e in edges:
        adj[e["source"]].add(e["target"])
        adj[e["target"]].add(e["source"])

    # Find connected clusters via BFS
    visited = set()
    clusters = []
    for nid in adj:
        if nid in visited:
            continue
        cluster = []
        stack = [nid]
        while stack:
            n = stack.pop()
            if n in visited:
                continue
            visited.add(n)
            cluster.append(n)
            stack.extend(adj[n] - visited)
        if len(cluster) >= 2:
            clusters.append(cluster)

    result = {}
    for cluster in clusters:
        max_peers = max(len(adj[n]) for n in cluster)
        if max_peers == 0:
            continue

        # Check for ESP-Mesh-Lite override
        with state.lock:
            for n in cluster:
                lite = state.mesh_lite_nodes.get(n)
                if lite and lite.get("layer") == 0:
                    result[n] = {"gateway_score": 1.0, "role": "gateway"}
                    # Don't bother scoring rest of cluster
                    break
            else:
                # Heuristic scoring
                signals = sorted(
                    [(n, nodes[n]["signal_dbm"]) for n in cluster if n in nodes],
                    key=lambda x: x[1], reverse=True
                )
                sig_rank = {nid: 1.0 - (i / len(signals))
                            for i, (nid, _) in enumerate(signals)}

                dev_cache = {n: state.device_history.get(n) for n in cluster}

            for n in cluster:
                if n in result:  # ESP override already set
                    continue
                dev = dev_cache.get(n)
                peer_ratio = len(adj[n]) / max_peers
                sig_r = sig_rank.get(n, 0.5)
                is_ap = 1.0 if (dev and getattr(dev, 'frame_count', 0) > 0
                                and getattr(dev, 'last_ssid', '')) else 0.0
                channels = len(getattr(dev, 'channels_seen', set()) or set()) if dev else 1
                total_ch = len(set(
                    ch for nn in cluster
                    for ch in (getattr(dev_cache.get(nn), 'channels_seen', set()) or set())
                )) or 1
                ch_ratio = channels / total_ch

                score = (peer_ratio * 0.4 + sig_r * 0.3
                         + is_ap * 0.2 + ch_ratio * 0.1)
                result[n] = {"gateway_score": round(score, 3), "role": "node"}

        # Mark highest scorer in cluster as gateway
        best = max((n for n in cluster if n in result),
                   key=lambda n: result[n]["gateway_score"], default=None)
        if best and result[best]["gateway_score"] > 0.3:
            result[best]["role"] = "gateway"

    return result
```

**Integration point:** Called after `edges` list is built in `mesh_viz_topology()`, before `return jsonify(...)`. Results merged into node dicts.

**Consumers:**
- Frontend `MeshGraph.jsx` — reads `node.gateway_score` and `node.role`

---

### Enhancement 3: Confidence-Decay Blast Radius

**Current data flow:**

```
risk_scoring._score_chain_involvement(bssid)
  → state.lock
  → iterate state.chain_candidates
  → if bssid in cand.devices → flat 15 points
  → return (15, "Part of N-hop relay chain (corr: X.XX)")
```

**New data flow:**

```
risk_scoring._score_chain_involvement(bssid)
  → state.lock
  → iterate state.chain_candidates
  → if bssid in cand.devices:
    → idx = devices.index(bssid)
    → hop_distance = min(idx, len(devices) - 1 - idx)
    → decay = cand.correlation_score * (0.85 ** hop_distance)
    → track max_impact across all chains
  → points = int(max_impact * 20)
  → return (points, f"Chain involvement (impact={max_impact:.2f}, ...)")
```

**What changes:**

| Before | After |
|--------|-------|
| Flat 15 pts for any chain membership | 0-20 pts scaled by position × correlation |
| Uses `cand.correlation_score` for display only | Uses it for actual scoring math |
| First match returns immediately | Checks ALL chains, takes max impact |

**Precise change (single function):**

```python
def _score_chain_involvement(bssid: str) -> Tuple[int, str]:
    """Part of a detected relay chain — confidence decays per hop from endpoint."""
    max_impact = 0.0
    best_chain_info = ""
    with state.lock:
        for _key, cand in state.chain_candidates.items():
            if bssid not in cand.devices:
                continue
            idx = cand.devices.index(bssid)
            hop_distance = min(idx, len(cand.devices) - 1 - idx)
            decay = cand.correlation_score * (0.85 ** hop_distance)
            if decay > max_impact:
                max_impact = decay
                best_chain_info = (
                    f"Part of {len(cand.devices)}-hop chain "
                    f"(corr:{cand.correlation_score:.2f}, "
                    f"hop:{hop_distance}, impact:{decay:.2f})"
                )
    if max_impact > 0:
        points = max(1, int(max_impact * 20))
        return points, best_chain_info
    return 0, ""
```

**Consumers impacted:**
- `score_device()` calls `_score_chain_involvement(bssid)` — no signature change, returns same `(int, str)` tuple
- Score range changes from {0, 15} to {0, 1-20} — still within the 0-100 composite budget
- **`_eval_rogue_mesh()`** in `rules/eval_mesh.py` line 42-48 also reads `state.detected_chains` for chain score — this is SEPARATE from risk scoring, uses chain data directly, and is NOT affected by our change

---

## Part 2: Security Review

### Threat: Confidence manipulation via crafted frames

**Risk:** An attacker could craft frames that produce high cosine similarity to mimic legitimate correlation patterns, artificially inflating confidence scores.

**Mitigation:** This is already possible today — the attacker can already trigger CHAIN_CORREL alerts. Confidence scoring doesn't create a new attack surface; it just makes existing scores visible. The decay model actually HELPS here: an attacker injecting relay-looking traffic between their devices would have high correlation at endpoints but the interior nodes (which might be innocent) would have decayed scores.

**Verdict:** No new risk.

### Threat: Gateway score gaming

**Risk:** An attacker could position a rogue AP to score highest on the gateway heuristic (strongest signal, most connections, multi-channel).

**Mitigation:** Gateway scoring is informational/display only — it doesn't affect alerting thresholds or risk scores. It helps operators visually identify mesh structure. An attacker who is already the most connected, strongest-signal, multi-channel device is already the biggest threat regardless of whether we label it "gateway."

**Verdict:** No new risk. Consider: do NOT use gateway_score as a risk reduction factor.

### Threat: Confidence as false reassurance

**Risk:** Low-confidence edges might cause operators to dismiss real threats. "It's only 0.6 confidence, probably nothing."

**Mitigation:** Default confidence threshold slider at 0.0 (show all). Confidence only affects visual opacity, not alerting. The risk scoring system uses the decay model independently — a low-confidence chain still generates points, just fewer.

**Verdict:** Acceptable. Document that low confidence ≠ low threat.

### Threat: Integer overflow in decay calculation

**Risk:** `0.85 ** hop_distance` with very long chains.

**Mitigation:** `hop_distance = min(idx, len(devices) - 1 - idx)` — for a 200-device chain (our max_correlation_devices), max hop_distance is 100. `0.85^100 ≈ 2.6e-8`. `int(0.5 * 2.6e-8 * 20) = 0`. Floor is handled by `max(1, ...)`. No overflow risk with Python's arbitrary precision.

**Verdict:** Safe.

### Threat: State lock contention in gateway scoring

**Risk:** `_compute_gateway_scores()` takes `state.lock` to read device history inside the topology endpoint.

**Mitigation:** The topology endpoint already holds `state.lock` for the entire node/edge build (line 63). Gateway scoring runs inside the same lock scope. No additional lock acquisition needed. Single reader, no write contention.

**Verdict:** No change to lock profile.

### Review: No new network exposure
- No new API endpoints
- No new config keys that bypass auth
- No new file I/O
- No new external dependencies
- All changes are to in-memory data structures within existing locked sections

---

## Part 3: False-Positive Analysis — Why Normal APs Score High

### The Problem

Normal home mesh systems (eero, Orbi, Deco, UniFi) and multi-AP enterprise deployments trigger ROGUE_MESH alerts because they legitimately exhibit the same behaviors as actual rogue meshes:

| Indicator | Points | Legit mesh triggers? |
|-----------|--------|---------------------|
| Hidden SSID | +25 | Yes — eero hides backhaul SSID |
| WiFi 6 (HE) | +20 | Yes — all modern consumer mesh is WiFi 6 |
| OUI cluster (2+ same vendor) | +25 | Yes — mesh = multiple same-vendor APs |
| Known mesh vendor OUI | +10 | Yes — eero/Orbi/Deco are "known mesh" |
| 3+ node topology | +15 | Yes — typical home mesh is 3 nodes |
| Dual-role AP+client | +30 | Yes — mesh nodes are both |
| Broadcast relay pattern | +25 | Yes — mesh forwarding |

**A normal 3-node eero system scores: 25 (hidden) + 20 (HE) + 25 (OUI) + 10 (known) + 15 (3-node) + 30 (dual-role) + 25 (relay) = 150 points** — well above the threshold of 50, triggering CRITICAL severity.

### How Our Three Enhancements Help

#### 1. Confidence-Weighted Edges Distinguish Legitimate from Rogue

The key insight: **legitimate consumer mesh systems are NOT doing data exfiltration.** They have OUI cluster edges and dual-role behavior, but they do NOT have high-confidence timing-correlated data relay chains.

With confidence on edges, the mesh viz and scoring can differentiate:

| Pattern | Legit mesh | Rogue mesh |
|---------|-----------|------------|
| OUI cluster edge | confidence 0.8 (known vendor) | confidence 0.6 (unknown vendor) |
| Timing chain edge | **absent** — no correlated data exfil | confidence 0.7-0.95 |
| Sustained flow edge | present but low confidence (normal traffic) | high confidence (exfil pattern) |

**Actionable change:** In `_mesh_standard_indicators()` line 42-48, the chain involvement check gives +30 flat. With confidence-weighted chains, we can scale this:

```python
# BEFORE: flat +30 for any chain involvement
score += 30
evidence.append(f"in {chain_size}-device chain (r={corr:.2f})")

# AFTER: scale by correlation strength
chain_pts = int(corr * 30)  # corr=0.95 → 28pts, corr=0.55 → 16pts
score += chain_pts
evidence.append(f"in {chain_size}-device chain (r={corr:.2f}, +{chain_pts})")
```

This alone doesn't solve the problem for legit mesh that has NO chains, but it makes the chain score more meaningful.

#### 2. Gateway Scoring Enables "Commercial Mesh" Classification

The gateway heuristic, combined with `_COMMERCIAL_MESH_VENDORS`, lets us identify **known legitimate mesh topologies.** If we detect:
- A cluster with a known commercial mesh vendor OUI (eero, Orbi, Deco, UniFi)
- With a clear gateway node (highest connectivity, strongest signal)
- Where the gateway is the AP and leaf nodes are mesh extenders

...then this pattern is almost certainly a **neighbor's home mesh**, not an attack.

**Actionable change:** Add a `_commercial_mesh_reduction()` to `_eval_rogue_mesh()`:

```python
def _commercial_mesh_reduction(bssid: str, oui: str, nodes: dict, edges: list) -> Tuple[int, list]:
    """Reduce score for devices that appear to be part of a commercial home mesh."""
    from detection.mesh import _COMMERCIAL_MESH_VENDORS
    vendor = _COMMERCIAL_MESH_VENDORS.get(oui)
    if not vendor:
        return 0, []

    with state.lock:
        cluster = state.vendor_cluster_tracker.get(oui)
        if not cluster:
            return 0, []

        macs = cluster["macs"]
        # Only reduce if ALL cluster members are unauthorized (neighbor's network)
        # If any are authorized, this is our own mesh and should be whitelisted properly
        from detection.mesh import _is_authorized_inline
        any_auth = any(_is_authorized_inline(m) for m in macs)
        if any_auth:
            return 0, []  # Partial auth = not a neighbor, user should authorize all

        # Check: does this cluster have timing-correlated chains?
        chains_involving_cluster = False
        for chain in getattr(state, 'detected_chains', []):
            chain_devs = set(chain.get('devices', []))
            if chain_devs.intersection(macs) and chain.get('correlation_score', 0) > 0.7:
                chains_involving_cluster = True
                break

        if chains_involving_cluster:
            return 0, []  # Commercial vendor but doing suspicious relay — don't reduce

    # Commercial mesh, no exfil chains → likely neighbor's network
    reduction = -40
    return reduction, [f"commercial mesh ({vendor}) — likely neighbor network"]
```

**This is the biggest lever.** A 3-node eero with no exfil chains would go from score 150 to 110, and with the threshold at 50 it still triggers — but we can combine this with the next insight:

#### 3. Confidence-Decay Blast Radius Reduces Collateral Damage

Currently, if ONE device in an OUI cluster is part of a timing chain, the chain involvement score (+15 in risk scoring, +30 in rogue mesh eval) applies equally to all cluster members. With decay:

- Device actually in the chain endpoint: full points
- Device 1 hop away in the OUI cluster: no chain involvement (not in the chain at all)

This prevents "guilt by association" where a neighbor's eero node gets elevated risk because a completely different device happened to be timing-correlated.

### Proposed Scoring Adjustments (Combined Effect)

**New scoring factors for `_eval_rogue_mesh`:**

| Factor | Current | Proposed | Rationale |
|--------|---------|----------|-----------|
| Commercial mesh vendor (no chains) | +0 (not scored) | **-40** | Neighbor's eero/Orbi/Deco/UniFi |
| Chain involvement | flat +30 | `int(corr * 30)` (16-30) | Scale by actual correlation |
| External mesh classification | +0 (separate rule) | **-20** | Already classified as external |
| All nodes same SSID as known network | +0 | **-15** | Same SSID as an authorized AP |

**Revised scoring for the 3-node eero example:**

| Factor | Before | After |
|--------|--------|-------|
| Hidden SSID | +25 | +25 |
| WiFi 6 (HE) | +20 | +20 |
| OUI cluster | +25 | +25 |
| Known mesh OUI | +10 | +10 |
| 3+ topology | +15 | +15 |
| Dual-role | +30 | +30 |
| Broadcast relay | +25 | +25 |
| **Commercial mesh reduction** | — | **-40** |
| **External mesh classification** | — | **-20** |
| **Total** | **150** | **90** |

Still MEDIUM severity at 90. But critically, this neighbor's network no longer generates CRITICAL alerts. And if the operator authorizes even one node, the `is_authorized_or_mesh_sibling()` check suppresses the whole cluster.

**For actual rogue mesh (unknown vendor, with exfil chains):**

| Factor | Score |
|--------|-------|
| Hidden SSID | +25 |
| WiFi 6 (HE) | +20 |
| OUI cluster (unknown vendor) | +25 |
| 3+ topology | +15 |
| Dual-role | +30 |
| Chain involvement (corr 0.9) | +27 |
| Commercial mesh reduction | **0** (not commercial vendor) |
| **Total** | **142** → CRITICAL |

The gap between legit (90) and rogue (142) is now clear. And with the "likely neighbor" tag in the evidence string, operators immediately see why it's lower.

### Additional Recommendation: New Config Key

```python
"commercial_mesh_reduction_enabled": True,  # Reduce scores for known mesh vendors
```

Allows operators in high-security environments (SCIF, etc.) to disable the reduction and treat ALL mesh as hostile.

---

## Part 4: Implementation Blueprint

### Phase 1: Backend Changes (no frontend, no rebuild needed)

**Files:**
1. `engines/risk_scoring.py` — Rewrite `_score_chain_involvement()` with decay
2. `web/mesh_viz.py` — Add `confidence` to all edge types, add `_compute_gateway_scores()`, merge into response
3. `rules/eval_mesh.py` — Scale chain involvement by correlation, add `_commercial_mesh_reduction()`
4. `config_schema.py` — Add `"commercial_mesh_reduction_enabled": True`

**Tests:**
5. `tests/test_confidence_decay.py` — Decay math, edge cases
6. `tests/test_gateway_scoring.py` — Cluster identification, ESP override
7. `tests/test_commercial_mesh_reduction.py` — Vendor matching, chain override

### Phase 2: Frontend Changes (requires rebuild)

**Files:**
8. `MeshGraph.jsx` — Confidence-based opacity/width, gateway indicators, confidence threshold slider

### Execution Order

1. Write and run tests first (TDD for the math)
2. Backend changes (risk_scoring → mesh_viz → eval_mesh → config)
3. Run full test suite
4. Frontend changes
5. Rebuild dist
6. Push, verify CI
