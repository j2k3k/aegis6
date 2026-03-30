# ADR-001: Adaptive Threshold Resolution — Environment + Baseline

**Status:** Proposed
**Date:** 2026-03-30
**Deciders:** Jake

## Context

Aegis-6 has two independent systems that understand "what's normal" in the monitored environment, but they don't talk to each other:

**System 1 — Deployment Environments** (setup wizard, `_ENVIRONMENT_PRESETS`):
Five posture profiles (Secure Facility, Corporate, Conference/Event, Field Ops, Home Lab) selected during setup. Currently each profile hardcodes exactly 4 threshold values (`deauth_threshold`, `burst_threshold`, `jitter_threshold`, `alert_cooldown`) out of 50+ detection-relevant thresholds. The preset values are written directly into `aegis6.yaml` via `config_update()`, making them indistinguishable from user-set values.

**System 2 — Environmental Baselines** (`baseline.py`, `state.active_baseline`):
Captured snapshots of the real RF environment — device inventory, SSIDs, vendors, channels, signal levels, security posture. Currently used for: (a) channel expectation learning, (b) new-device alerting on compare, (c) risk score +20 if device not in baseline, and (d) deauth statistical baseline (separate system). **Not used at all** for tuning detection thresholds, despite containing exactly the measured data needed to do so.

**The gap:** A "Corporate Office" with 200 APs and 2,000 clients should not have the same karma threshold (15 SSIDs) as a "Corporate Office" with 8 APs and 30 clients. The deployment environment sets the *posture* (how paranoid), but the baseline provides the *ground truth* (what's actually here). Both must compose into effective thresholds.

**Additional problems with current design:**
- Environment presets write raw values into yaml — no provenance tracking. Impossible to tell if `deauth_threshold: 50` was set by the user, by the "corporate" preset, or is the code default.
- Only 4 of 50+ thresholds are environment-aware. The other 46 use flat defaults regardless of whether you're in a SCIF or a hotel lobby.
- Baseline data sits in `state.active_baseline` but zero detection rules read it to adjust sensitivity.
- `burst_threshold` in environment presets still references the old 55KB default (now 5000KB after the rule audit). The preset values are stale.

## Decision

Implement a three-layer threshold resolution pipeline: **Code Default → Environment Posture → Baseline Context**, with user overrides trumping all layers. Introduce a `ThresholdResolver` that computes effective thresholds from all three sources and exposes provenance (where each threshold value came from).

## Architecture

### Resolution Pipeline

```
┌─────────────────────────────────────────────────────────┐
│              Threshold Resolution Order                  │
│                                                         │
│  Layer 0: Code Default (config.py DEFAULTS)             │
│     → base value for every threshold                    │
│                                                         │
│  Layer 1: Environment Posture (deployment profile)      │
│     → category-based multipliers applied to defaults    │
│     → "how paranoid should I be?"                       │
│                                                         │
│  Layer 2: Baseline Context (active baseline metrics)    │
│     → proportional scaling from measured environment    │
│     → "what's actually normal here?"                    │
│                                                         │
│  Layer 3: User Override (aegis6.yaml explicit values)   │
│     → always wins, never overwritten by system          │
│                                                         │
│  Resolution:                                            │
│    user_override ?? (default × env_mult × baseline_adj) │
└─────────────────────────────────────────────────────────┘
```

### Threshold Categories

Not all thresholds should scale. Group them by what drives their sensitivity:

| Category | Scales With | Example Thresholds |
|----------|-------------|-------------------|
| `attack` | Environment posture only | `deauth_threshold`, `pmkid_attempt_threshold`, `mac_spoof_sn_threshold`, `mac_spoof_rssi_threshold` |
| `traffic` | Posture × device density | `burst_threshold`, `exfil_volume_threshold`, `gtk_abuse_floor`, `distributed_burst_threshold` |
| `behavioral` | Posture × SSID/vendor diversity | `karma_ssid_threshold`, `signal_variance_threshold`, `rapid_hop_min_channels` |
| `structural` | Never scales | `clock_skew_min_samples`, `beacon_hash_change_threshold`, `clock_skew_similarity_ppm` |
| `policy` | Never scales | Open network detection, WEP detection |
| `timing` | Posture only | `alert_cooldown`, `correlation_window`, `deauth_window` |

Structural and policy thresholds are physics-based or compliance-based — device density doesn't change whether a clock skew mismatch is suspicious.

### Environment Multiplier Table

Multiplier < 1.0 = more sensitive (fires sooner). Multiplier > 1.0 = less sensitive (tolerates more).

| Category | `secure_facility` | `corporate` | `conference` | `field_ops` | `home_lab` |
|----------|-------------------|-------------|--------------|-------------|------------|
| `attack` | 0.3 | 1.0 | 2.5 | 0.5 | 2.0 |
| `traffic` | 0.4 | 1.0 | 3.0 | 0.6 | 2.0 |
| `behavioral` | 0.5 | 1.0 | 2.0 | 0.6 | 1.5 |
| `timing` | 0.3 | 1.0 | 2.0 | 0.5 | 2.0 |

**Corporate is always 1.0** — it's the reference point. All defaults are tuned for corporate. Other environments scale relative to it.

Examples of what this means:
- `karma_ssid_threshold` default = 15. Secure facility: `15 × 0.5 = 8` (flag at 8 SSIDs). Conference: `15 × 2.0 = 30` (tolerate 30 SSIDs from busy event APs).
- `alert_cooldown` default = 30s. Secure facility: `30 × 0.3 = 9s` (rapid alerts). Home lab: `30 × 2.0 = 60s` (fewer interruptions).
- `deauth_threshold` default = 50. Secure facility: `50 × 0.3 = 15`. Field ops: `50 × 0.5 = 25`.

### Baseline-Derived Context

When a baseline is active, compute `BaselineContext` from `state.active_baseline["devices"]`:

```python
@dataclass
class BaselineContext:
    device_count: int          # total BSSIDs in baseline
    ssid_count: int            # unique SSIDs
    vendor_count: int          # unique OUI prefixes
    open_ssid_count: int       # SSIDs with OPEN security
    channel_count: int         # unique channels in use
    avg_signal: float          # mean avg_signal across all devices
    signal_spread: float       # std of avg_signal (environment noisiness)
    mesh_cluster_count: int    # groups of 3+ same-OUI devices (mesh networks)

    @property
    def density_factor(self) -> float:
        """Scale thresholds by device density."""
        if self.device_count < 10:
            return 0.8    # sparse — slightly more sensitive
        elif self.device_count < 50:
            return 1.0    # normal
        elif self.device_count < 200:
            return 1.3    # dense — raise traffic thresholds
        else:
            return 2.0    # extreme — significantly raise noise thresholds

    @property
    def ssid_factor(self) -> float:
        """Scale SSID-based thresholds by SSID diversity."""
        return max(1.0, self.ssid_count / 15.0)
```

**Baseline adjustments by category:**
- `traffic` thresholds: multiply by `density_factor` (more devices = more normal traffic)
- `behavioral` thresholds: multiply by `ssid_factor` for SSID-related rules, `density_factor` for others
- `attack` and `timing` thresholds: no baseline adjustment (posture-only)

### Provenance Tracking

Current problem: `config_update()` writes to CONFIG with no record of who set the value. After environment preset runs, `CONFIG["deauth_threshold"] = 10` and there's no way to know if the user typed that or the system computed it.

Solution: track a `_user_overrides` set — keys the user has explicitly set in `aegis6.yaml` or via the Settings API.

```python
# In config.py
_user_overrides: Set[str] = set()   # keys explicitly set by user

def load_config():
    # ... load aegis6.yaml ...
    # Any key present in yaml is a user override
    _user_overrides.update(yaml_data.keys())

def resolve_threshold(key: str) -> Tuple[value, str]:
    """Returns (effective_value, source) where source is one of:
    'user', 'baseline', 'environment', 'default'"""
    if key in _user_overrides:
        return CONFIG[key], "user"
    # ... compute from env + baseline ...
```

This allows the UI to show provenance: "deauth_threshold: 15 (from: Secure Facility × 0.3)" vs "deauth_threshold: 42 (user override)".

### Threshold Category Registry

Each tunable threshold is registered with its category:

```python
# In threshold_resolver.py
THRESHOLD_REGISTRY = {
    # Attack sensitivity
    "deauth_threshold":           ("attack",      int),
    "pmkid_attempt_threshold":    ("attack",      int),
    "mac_spoof_sn_threshold":     ("attack",      int),
    "mac_spoof_rssi_threshold":   ("attack",      int),
    "broadcast_reflection_threshold": ("attack",   int),

    # Traffic volume
    "burst_threshold":            ("traffic",     int),
    "exfil_volume_threshold":     ("traffic",     int),
    "gtk_abuse_floor":            ("traffic",     int),
    "distributed_burst_threshold":("traffic",     int),
    "exfil_timing_burst_count":   ("traffic",     int),

    # Behavioral
    "karma_ssid_threshold":       ("behavioral",  int),
    "signal_variance_threshold":  ("behavioral",  int),
    "rapid_hop_min_channels":     ("behavioral",  int),
    "hidden_ssid_cluster_min":    ("behavioral",  int),
    "covert_channel_min_indicators": ("behavioral", int),

    # Timing
    "alert_cooldown":             ("timing",      int),
    "correlation_window":         ("timing",      int),
    "deauth_window":              ("timing",      int),

    # Structural (never scales)
    "clock_skew_min_samples":     ("structural",  int),
    "beacon_hash_change_threshold": ("structural", int),

    # Policy (never scales)
    # (open network, WEP detection have no thresholds — they fire on type match)
}
```

### Resolution Function

```python
def resolve_threshold(key: str, baseline_ctx: Optional[BaselineContext] = None) -> Any:
    """Compute effective threshold from all layers."""
    if key in _user_overrides:
        return CONFIG[key]  # user always wins

    default = DEFAULTS[key]
    category, dtype = THRESHOLD_REGISTRY.get(key, ("structural", type(default)))

    # Layer 1: Environment multiplier
    env = CONFIG.get("deployment_environment", "corporate")
    env_mult = ENV_MULTIPLIERS[env].get(category, 1.0)

    # Layer 2: Baseline adjustment
    baseline_mult = 1.0
    if baseline_ctx and category == "traffic":
        baseline_mult = baseline_ctx.density_factor
    elif baseline_ctx and category == "behavioral":
        baseline_mult = baseline_ctx.ssid_factor

    # Compute and clamp
    raw = default * env_mult * baseline_mult
    effective = dtype(max(1, raw))  # never go below 1
    return effective
```

### When Resolution Runs

**NOT per-packet.** Recompute on state changes:

1. **Startup** — resolve all thresholds from stored env + active baseline
2. **Environment change** — user selects new profile → recompute all
3. **Baseline activation/deactivation** — baseline loaded/cleared → recompute all
4. **User override via Settings API** — mark key as user-override, skip for that key

Store resolved values in `CONFIG` (so existing `CONFIG.get()` calls work unchanged) but track provenance separately. Zero changes to rule code.

### API Surface

```
GET  /api/thresholds              → all thresholds with effective values + provenance
GET  /api/thresholds/:key         → single threshold detail
PUT  /api/thresholds/:key         → user override (marks as user-set)
DELETE /api/thresholds/:key       → remove user override (revert to computed)
GET  /api/thresholds/preview?env=secure_facility
     → preview what thresholds would be for a different environment
```

### UI Integration

Settings page shows each threshold with:
- Current effective value
- Source badge: `🔒 User` | `🏢 Corporate` | `📊 Baseline` | `⚙️ Default`
- Slider/input to override
- "Reset to computed" button (removes user override)

## Options Considered

### Option A: Static Environment Presets (current)

Each environment hardcodes raw threshold values. Baselines don't affect thresholds.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Low |
| Accuracy | Poor — same "corporate" preset for 10-device and 2000-device offices |
| Maintenance | High — must update preset values whenever defaults change |
| Provenance | None — can't tell user-set from preset-set |

**Pros:** Simple, already implemented.
**Cons:** Only 4 of 50+ thresholds covered. Baseline data wasted. Presets already stale (burst_threshold still references old 55KB default). No scaling by actual environment.

### Option B: Baseline-Only Dynamic Thresholds

Eliminate environment profiles entirely. Derive all thresholds from baseline metrics.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Accuracy | Good when baseline exists, poor without one |
| Maintenance | Low — thresholds auto-adapt |
| Provenance | Partial — baseline-computed vs default |

**Pros:** Fully adaptive, no manual profile selection.
**Cons:** Requires baseline to be captured and activated — useless on first boot. Doesn't capture *intent* — a SCIF with 10 devices and a home lab with 10 devices have identical baselines but should have very different postures.

### Option C: Layered Resolution Pipeline (proposed)

Environment posture × baseline context × user overrides, with category-based multipliers and provenance tracking.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium-High |
| Accuracy | Best — posture + measured reality + user intent |
| Maintenance | Low — defaults are reference point, everything scales from them |
| Provenance | Full — every threshold shows where its value came from |

**Pros:** Composes posture (intent) with baseline (reality). Covers all 50+ thresholds via category multipliers instead of hardcoding each. User overrides always respected. Existing rule code unchanged.
**Cons:** More moving parts. Multiplier tables need tuning. Need to handle edge cases (stale baseline, no baseline, extreme values).

## Trade-off Analysis

Option A is already showing cracks — stale preset values, only 4 thresholds, no baseline integration. Option B is elegant but breaks on first boot and can't distinguish a sensitive deployment from a casual one with the same device count. Option C composes both signals correctly: the environment tells us *how paranoid to be*, the baseline tells us *what's normal here*, and the user can override anything.

The key risk with Option C is multiplier tuning — bad multipliers produce worse results than flat defaults. Mitigation: make multipliers conservative (close to 1.0), log effective values at startup for debugging, and provide the preview API so operators can see what they'll get before committing.

## Consequences

**What becomes easier:**
- Deploying to a new environment: select profile, capture baseline, thresholds auto-tune
- Understanding why a threshold has a particular value (provenance)
- Adding new thresholds: register category, multipliers apply automatically
- Updating defaults: one place changes, all environments scale proportionally

**What becomes harder:**
- Reasoning about exact threshold values (now computed, not static)
- Debugging false positives (need to check provenance, not just CONFIG)
- Testing (must test with multiple env/baseline combinations)

**What we'll need to revisit:**
- Multiplier values after field testing (start conservative, tune from real data)
- Whether `density_factor` breakpoints (10/50/200) match real-world deployment sizes
- Whether any thresholds need non-linear scaling (log scale for extreme density?)
- The stale preset values in `_ENVIRONMENT_PRESETS` should be removed entirely (replaced by multiplier table)

## Implementation Plan

### Phase 1: Foundation (threshold_resolver.py)

1. Create `threshold_resolver.py` with:
   - `THRESHOLD_REGISTRY` — category mapping for all 50+ thresholds
   - `ENV_MULTIPLIERS` — multiplier table for 5 environments × 4 categories
   - `BaselineContext` dataclass with factory from `state.active_baseline`
   - `resolve_threshold()` function
   - `resolve_all()` — batch resolve, write to CONFIG
2. Add `_user_overrides` tracking to `config.py`
3. Add `deployment_environment` config key (persisted, not computed)
4. Replace `_ENVIRONMENT_PRESETS` raw values with `resolve_all()` call

### Phase 2: Integration

5. Call `resolve_all()` at startup, on env change, on baseline activate/deactivate
6. Add `/api/thresholds` endpoints for provenance visibility
7. Update `compare_to_baseline()` to trigger threshold recomputation
8. Add baseline context logging at activation time

### Phase 3: UI

9. Settings page: threshold table with provenance badges
10. Environment selector: preview API shows projected thresholds
11. "Reset to computed" per-threshold button

### Phase 4: Validation

12. Unit tests: resolution pipeline with all layer combinations
13. Integration tests: env change + baseline activate/deactivate cycles
14. Field testing: capture multiplier effectiveness data from real deployments
