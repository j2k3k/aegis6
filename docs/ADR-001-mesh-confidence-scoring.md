# ADR-001: Confidence-Weighted Mesh Edges, Gateway Scoring, and Blast-Radius Decay

**Status:** Proposed
**Date:** 2026-04-06
**Deciders:** Jake

## Context

Aegis-6's mesh detection currently works across three independent systems that don't share a common confidence model:

1. **Correlation engine** (`engines/correlation.py`) — Computes cosine similarity on frame-size timing vectors. Produces a raw `correlation_score` (0.0–1.0) stored in `chain_detections`, but this score isn't surfaced to the mesh visualization, risk scoring, or attack chain engines in a uniform way.

2. **Mesh detection** (`detection/mesh.py`, `detection/esp_mesh.py`) — Identifies 802.11s mesh beacons, ESP-Mesh-Lite vendor IEs, and OUI clusters. These are binary (detected/not-detected) with no confidence weighting. The ESP32 fingerprint score (0–100) exists but isn't propagated to edges.

3. **Attack chains** (`engines/attack_chains.py`) — Template-based step matching with temporal constraints. Completed chains have event counts and duration but no propagated confidence through the hop path.

**Problem:** A CHAIN_CORREL alert with correlation 0.95 looks identical to one with 0.55. The mesh graph treats all edges equally. There's no way to identify which node in a mesh cluster is the gateway/root (except ESP-Mesh-Lite which has explicit layer info). And when tracing impact through chains, each hop is treated equally regardless of link quality.

**Constraints:**
- Raspberry Pi 4/5 (1–8GB RAM), already running 27 services
- No new threads, no new engines, no iterative graph algorithms
- Changes must be backward-compatible with existing DB schema
- Frontend mesh graph already has edge types and node sizing — we extend, not replace

## Decision

Add three lightweight enhancements to the existing correlation and mesh detection pipeline:

### Enhancement 1: Confidence-Weighted Edges

Add a `confidence` field to every mesh/correlation edge, computed from data we already have.

### Enhancement 2: Gateway Node Scoring

Score each node in a detected cluster to identify the probable gateway/root.

### Enhancement 3: Confidence-Decay Blast Radius

When tracing impact through mesh chains, multiply confidence at each hop instead of just counting hops.

## Detailed Design

### 1. Confidence-Weighted Edges

**Where:** `engines/correlation.py` — `_report_chain()` and relay detection paths
**Where:** `detection/mesh.py` — `check_vendor_cluster()` and mesh beacon tracking
**Where:** `web/mesh_viz.py` — topology endpoint

**Confidence formula per edge type:**

| Edge Type | Formula | Range |
|-----------|---------|-------|
| Timing chain | `correlation_score` (already computed via cosine similarity) | 0.0–1.0 |
| Cross-channel relay | `_compute_relay_score()` (already computed) | 0.0–1.0 |
| OUI cluster | `0.6` (same vendor) or `0.8` (known mesh vendor) | 0.6–0.8 |
| 802.11s mesh | `0.95` (beacon IE 113+114 present) | 0.95 |
| ESP-Mesh-Lite | `esp32_score / 100.0` (fingerprint confidence) | 0.0–1.0 |
| P2P session | `min(1.0, frame_count / 50)` (interaction depth) | 0.0–1.0 |

**Changes required:**

`engines/correlation.py`:
- `_report_chain()`: Include `correlation_score` in the chain detection details dict (it's already computed, just not always forwarded)
- Relay alerts: Include `relay_score` in alert details

`detection/mesh.py`:
- `check_vendor_cluster()`: Add `confidence` key to alert details based on `known_mesh` flag
- `check_mesh_beacon()`: Add `confidence: 0.95` to alert details

`web/mesh_viz.py` — `_build_topology()`:
- When building edges, read confidence from the source data and include in edge dict
- Default `confidence: 0.5` for edges with no explicit score (backward compat)

`chain_detections` table:
- No schema change needed — `details` is VARCHAR and already stores JSON. We add `"confidence"` key to the JSON.

**Frontend:**
- `MeshGraph.jsx`: Map `edge.confidence` to stroke opacity (0.3–1.0) and stroke width (1–3px)
- EdgeTypeToggles: Add a confidence threshold slider (default 0.0 = show all)

### 2. Gateway Node Scoring

**Where:** `web/mesh_viz.py` — new helper function called during topology build

**Scoring formula:**
```
gateway_score = (
    (unique_peers / max_peers_in_cluster) * 0.4    # connectivity ratio
  + signal_strength_rank * 0.3                       # strongest signal = likely central
  + (1.0 if is_ap else 0.0) * 0.2                   # APs more likely gateways
  + channel_diversity_ratio * 0.1                    # multi-channel presence
)
```

Where:
- `unique_peers`: Count of edges to this node in the cluster
- `max_peers_in_cluster`: Highest peer count in the cluster (normalizer)
- `signal_strength_rank`: `1.0 - (rank / cluster_size)` where rank 0 = strongest signal
- `is_ap`: True if device type is AP (has associated clients)
- `channel_diversity_ratio`: `channels_seen / total_channels_in_cluster`

**For ESP-Mesh-Lite:** Skip the heuristic — use `layer == 0` (root) directly from the tree.

**Output:** Each node in `/api/mesh/viz/topology` response gets a `gateway_score` (0.0–1.0). Highest score in each cluster gets `"role": "gateway"`.

**Frontend:**
- Gateway nodes get a distinct icon/border (e.g., diamond shape or gold ring)
- ThreatStrip shows gateway designation

**Compute cost:** One pass over nodes per cluster during the existing `_build_topology()` call. O(N) where N = nodes in cluster. No new data collection.

### 3. Confidence-Decay Blast Radius

**Where:** `engines/risk_scoring.py` — `_score_chain_involvement()`
**Where:** `engines/attack_chains.py` — `get_recent_chains()` output enrichment

**Current behavior:** `_score_chain_involvement()` gives a flat 15 points if a device is in any chain, with a small bonus weighted by `correlation_score`. No hop-distance decay.

**New behavior:**
```python
def _score_chain_involvement(self, bssid, global_ctx):
    max_impact = 0.0
    for chain in global_ctx.get("detected_chains", []):
        devices = chain.get("devices", [])
        if bssid not in devices:
            continue
        base_confidence = chain.get("correlation_score", 0.5)

        # Find shortest hop distance from any chain endpoint
        idx = devices.index(bssid)
        hop_distance = min(idx, len(devices) - 1 - idx)

        # Confidence decays by 0.85 per hop from nearest endpoint
        decay = base_confidence * (0.85 ** hop_distance)
        max_impact = max(max_impact, decay)

    if max_impact > 0:
        points = int(max_impact * 20)  # 0-20 points (was flat 15)
        return [{"points": points, "reason": f"Chain involvement (impact={max_impact:.2f})"}]
    return []
```

**Effect:**
- Device at chain endpoint with correlation 0.9: `0.9 * 0.85^0 = 0.9` → 18 points
- Device 1 hop from endpoint with correlation 0.9: `0.9 * 0.85^1 = 0.765` → 15 points
- Device 2 hops deep with correlation 0.7: `0.7 * 0.85^2 = 0.506` → 10 points
- Device 3 hops deep with low correlation 0.5: `0.5 * 0.85^3 = 0.307` → 6 points

This naturally gives endpoints (where data enters/exits) higher risk scores than interior relay nodes, and penalizes weakly-correlated chains.

**Compute cost:** Same loop as today, just adds a multiplication per hop. Negligible.

## Options Considered

### Option A: Lightweight scoring additions (CHOSEN)
| Dimension | Assessment |
|-----------|------------|
| Complexity | Low — extends existing functions |
| CPU cost | Near zero — arithmetic on existing data |
| Memory cost | Zero — no new data structures |
| Risk | Low — additive changes, backward compat |

**Pros:** No new threads/engines, no schema migration, works on Pi, testable in isolation
**Cons:** Not as sophisticated as graph algorithms (Leiden, PageRank)

### Option B: Full graph algorithm approach (Leiden + PageRank)
| Dimension | Assessment |
|-----------|------------|
| Complexity | High — new dependency, new engine thread |
| CPU cost | High — iterative O(N²) per cycle |
| Memory cost | Medium — full adjacency matrix in memory |
| Risk | Medium — could starve other engines on Pi |

**Pros:** Mathematically optimal community detection, academic rigor
**Cons:** Overkill for typical device counts (10–400), CPU budget doesn't exist on Pi

### Option C: Do nothing
**Pros:** No risk
**Cons:** Mesh graph remains flat, all edges look equal, no gateway identification, chain scoring is coarse

## Trade-off Analysis

Option A gives us 80% of the intelligence value at <1% of the compute cost of Option B. The key insight is that our correlation engine already computes most of the data we need — we're just not propagating it through the pipeline. On a Pi running 27 concurrent services, the constraint is CPU headroom, not algorithmic sophistication.

The gateway scoring heuristic won't be as accurate as a proper graph centrality algorithm, but for mesh clusters of 3–20 devices (our typical range), the "most connected + strongest signal + is AP" heuristic will correctly identify the gateway in the vast majority of cases.

## Consequences

- **Easier:** Operator can visually distinguish strong vs weak mesh links, identify gateway nodes at a glance, understand which chain members are highest risk
- **Harder:** Nothing — these are additive fields
- **Revisit:** If we ever run on beefier hardware (x86), Option B's Leiden clustering could replace the heuristic gateway scoring

## Action Items

1. [ ] Add `confidence` to correlation/mesh edge outputs in `engines/correlation.py` and `detection/mesh.py`
2. [ ] Add `gateway_score` computation to `web/mesh_viz.py` topology builder
3. [ ] Update `_score_chain_involvement()` in `engines/risk_scoring.py` with decay model
4. [ ] Update `MeshGraph.jsx` to render confidence (opacity/width) and gateway indicators
5. [ ] Add tests for confidence scoring, gateway identification, and decay math
6. [ ] Rebuild frontend dist after JSX changes

## Files Changed

| File | Change |
|------|--------|
| `engines/correlation.py` | Forward `correlation_score` and `relay_score` in alert/chain details |
| `detection/mesh.py` | Add `confidence` to vendor cluster and mesh beacon alerts |
| `web/mesh_viz.py` | Read confidence into edges, compute `gateway_score` per node |
| `engines/risk_scoring.py` | Rewrite `_score_chain_involvement()` with decay model |
| `web/frontend/src/components/DevicePanel/MeshGraph.jsx` | Confidence-based edge rendering, gateway indicators |
| `tests/test_correlation_confidence.py` | New: test confidence propagation |
| `tests/test_gateway_scoring.py` | New: test gateway heuristic |
| `tests/test_blast_radius_decay.py` | New: test decay math |
