# Aegis-6 UI Overhaul Proposal

**Inspired by Superhuman's design philosophy — adapted for a security operations tool.**

---

## Design Critique: Current State

### First Impression (2 seconds)

The current UI reads as "developer dashboard" — functional but unrefined. The deep navy backgrounds (#0b0b12, #131320) with indigo accents (#6366f1) feel generic, like a default Tailwind dark template rather than a deliberate design choice. The "hodgepodge" feeling comes from three root causes:

1. **Too many competing colors.** Six status colors, six risk-severity colors, plus accent, info, purple, and cyan — 14+ hues fighting for attention simultaneously.
2. **Inconsistent radius/elevation.** Border-radius values scatter from 2px to 20px across components. Some elements glow (nav pills, buttons), others use flat borders, others have no containment at all.
3. **Neon-on-black aesthetic** reads as "hacker tool" rather than "professional security platform."

### Usability

The layout itself is solid: StatusBar → mode router → AlertTicker is a proven pattern. The four-mode structure (Monitor, Investigate, Hunt, Dashboard) with lazy loading is well-architected. Side panels and overlay panels are cleanly separated. **Keep this structure.**

Issues:
- The glow effects on active tabs (`box-shadow: 0 0 12px rgba(99,102,241,.45)`) create visual noise without aiding navigation
- Pill-shaped badges (20px radius) next to 8px-radius cards create a "mixed kit" feeling
- The AlertTicker's dark red/amber backgrounds (#1a0505, #1a0d02) feel disconnected from the rest of the palette

### Visual Hierarchy

- Active mode pill has the strongest emphasis (glow + background) — correct
- But severity badges, status indicators, alert ticker, and accent-colored links all compete at similar visual weight
- Muted text (#8888a0) has good contrast on dark but feels cold and disconnected

### Consistency Problems

| Issue | Current | Problem |
|-------|---------|---------|
| Border radius | 2px, 3px, 4px, 6px, 8px, 20px | 6 different values — no system |
| Font weight | 400, 500, 600, 700 | Standard stops, nothing distinctive |
| Elevation | Glows, box-shadows, flat borders, no containment | Mixed metaphors |
| Accent usage | Indigo accent + purple + cyan + blue info | Multiple blue-purple hues blur together |
| Background steps | #0b0b12 → #131320 → #1c1c2e (3 steps) | Steps are too close, barely distinguishable |

---

## The Redesign: "Confident Restraint"

### Philosophy

Borrow Superhuman's core principle — **maximum confidence through minimum decoration** — but adapt it for a security operations context where severity colors are mandatory and information density is high.

The key moves:
1. **Warm the palette.** Replace cold blue-blacks with warm dark tones.
2. **One accent color.** Replace the indigo/purple/cyan/blue scatter with a single lavender accent.
3. **Two radii only.** 8px for small elements, 16px for cards/containers.
4. **Kill the glows.** Replace neon box-shadows with subtle border emphasis.
5. **Tighten typography.** Compressed headings, generous body text, distinctive weight.

---

## New Color Palette

### Dark Mode (Primary)

| Token | Old Value | New Value | Role |
|-------|-----------|-----------|------|
| `--aegis-bg` | `#0b0b12` (cold navy) | `#141318` (warm charcoal) | Base canvas |
| `--aegis-bg2` | `#131320` (cold navy) | `#1c1b22` (warm surface) | Secondary surface |
| `--aegis-bg3` | `#1c1c2e` (cold navy) | `#26242d` (warm elevated) | Tertiary surface |
| `--aegis-border` | `#2e2e42` (cold) | `#36333f` (warm plum-gray) | Borders, dividers |
| `--aegis-text` | `#e4e4ec` (cool white) | `#ece9e1` (warm cream white) | Primary text |
| `--aegis-muted` | `#8888a0` (cool gray) | `#908b83` (warm stone) | Secondary text |
| `--aegis-accent` | `#6366f1` (indigo) | `#cbb7fb` (lavender glow) | Primary accent |
| `--aegis-accent-text` | `#818cf8` (light indigo) | `#cbb7fb` (lavender glow) | Accent text |
| `--aegis-accent-bg` | `#4f46e5` (dark indigo) | `#7c6aad` (muted amethyst) | Accent on bg |
| `--aegis-card` | `#16162a` (cold navy) | `#1e1d25` (warm card) | Card surface |
| `--aegis-card-hover` | `#1e1e36` (cold) | `#27252f` (warm hover) | Card hover |
| `--aegis-on-color` | `#fff` | `#fff` | Text on colored bg (unchanged) |

**Rationale:** The warm undertone (slight brown/plum) replaces the cold navy that screams "generic dark mode." The backgrounds now have enough separation to be distinguishable (#141318 → #1c1b22 → #26242d is ~8 lightness steps each) while sharing a cohesive warm family.

### Light Mode

| Token | Old Value | New Value | Role |
|-------|-----------|-----------|------|
| `--aegis-bg` | `#f8f9fa` (cool gray) | `#f5f3ef` (warm parchment) | Base canvas |
| `--aegis-bg2` | `#ffffff` | `#ffffff` | Card surface (unchanged) |
| `--aegis-bg3` | `#f0f0f5` (cool) | `#ede9e3` (warm sand) | Elevated surface |
| `--aegis-border` | `#d0d0da` (cool) | `#d5d0c8` (parchment border) | Borders |
| `--aegis-text` | `#1a1a2e` (cold navy) | `#292827` (charcoal ink) | Primary text |
| `--aegis-muted` | `#606070` (cool) | `#6b6660` (warm stone) | Secondary text |
| `--aegis-accent-text` | `#4f46e5` (indigo) | `#714cb6` (amethyst link) | Accent text |
| `--aegis-accent-bg` | `#4338ca` (dark indigo) | `#5c3d96` (deep amethyst) | Accent bg |
| `--aegis-card` | `#ffffff` | `#ffffff` | Card (unchanged) |
| `--aegis-card-hover` | `#f5f5ff` (cool tint) | `#f9f7f3` (warm cream hover) | Card hover |

### Severity Colors (Keep, Refine Slightly)

Severity colors are functional — they communicate risk. Keep the hue assignments but darken slightly for better contrast on the warm backgrounds:

| Token | Old | New | Notes |
|-------|-----|-----|-------|
| `--aegis-risk-low` | `#10b981` | `#10b981` | Keep — green works |
| `--aegis-risk-med-low` | `#84cc16` | `#78b013` | Slightly deeper lime |
| `--aegis-risk-med` | `#f59e0b` | `#e8940a` | Slightly deeper amber |
| `--aegis-risk-med-high` | `#f97316` | `#ea6c12` | Slightly deeper orange |
| `--aegis-risk-high` | `#ef4444` | `#e03e3e` | Slightly deeper red |
| `--aegis-risk-critical` | `#dc2626` | `#c42020` | Deeper red for gravitas |
| `--aegis-danger` | `#ef4444` | `#e03e3e` | Align with risk-high |
| `--aegis-warning` | `#f59e0b` | `#e8940a` | Align with risk-med |
| `--aegis-success` | `#10b981` | `#10b981` | Keep |
| `--aegis-info` | `#3b82f6` | `#cbb7fb` | **Replace blue with lavender** — info is not a separate hue anymore |

**Removed tokens:** `--aegis-purple` and `--aegis-cyan` — these have no semantic role and add visual clutter. Any current usage should map to `--aegis-accent` (lavender).

### Interactive Elements

| Token | Old | New |
|-------|-----|-----|
| `--aegis-clickable` | `var(--aegis-accent-text)` | `var(--aegis-accent-text)` | (same pattern, new color) |
| `--aegis-clickable-hover` | `#a5b4fc` (light indigo) | `#ddd0ff` (light lavender) |

### Alert Ticker Backgrounds

| Token | Old | New |
|-------|-----|-----|
| `--aegis-ticker-critical` | `#1a0505` (pure red-black) | `#201518` (warm red-charcoal) |
| `--aegis-ticker-high` | `#1a0d02` (amber-black) | `#201a14` (warm amber-charcoal) |

---

## Typography Changes

### Font Stack (No Change)
Keep Inter + JetBrains Mono. We don't have Super Sans VF, and Inter is excellent for data-dense UIs.

### Weight Adjustment
Shift the default body weight from 400 to **450** (Inter supports variable weight). This mirrors Superhuman's 460 — slightly heavier than regular, reads more confident without being bold.

### Scale Adjustment

| Role | Old | New | Change |
|------|-----|-----|--------|
| `--aegis-font-xs` | 11px | 11px | — |
| `--aegis-font-sm` | 12px | 12px | — |
| `--aegis-font-base` | 13px | 13px | — |
| `--aegis-font-md` | 14px | 14px | — |
| `--aegis-font-lg` | 16px | 16px | — |

The size scale is fine for a data-dense security tool. The readability improvement comes from the weight bump and line-height adjustments:

```css
body {
  font-weight: 450;         /* was 400 — more confident */
  line-height: 1.50;        /* was browser default — generous */
  letter-spacing: -0.01em;  /* subtle tightening */
}

h1, h2, h3, .heading {
  font-weight: 560;         /* was 600/700 — between medium and semibold */
  line-height: 1.05;        /* tight, architectural */
  letter-spacing: -0.02em;  /* compressed */
}
```

---

## Component Changes

### Border Radius: Two Values Only

```css
:root {
  --aegis-radius-sm: 8px;   /* buttons, badges, inputs, small elements */
  --aegis-radius-lg: 16px;  /* cards, panels, modals, containers */
}
```

**Migration:**
- 2px, 3px, 4px → 8px
- 6px → 8px
- 8px → 8px (already correct)
- 20px pill shapes → 8px (kill the pills — nav tabs, alert badges become subtly rounded, not pill-shaped)

### Elevation: Border-First, No Glows

Replace all `box-shadow` glow effects with border-based elevation:

| Level | Treatment |
|-------|-----------|
| L0 (flat) | No border, background color only |
| L1 (contained) | `1px solid var(--aegis-border)` |
| L2 (emphasized) | `1px solid var(--aegis-accent)` with 0.15 opacity |
| L3 (floating) | `0 2px 8px rgba(0,0,0,0.25)` — one subtle shadow for overlays/panels only |

**Kill list:**
- `0 0 12px rgba(99,102,241,.45)` (nav pill glow) → border-bottom accent
- `0 0 8px var(--aegis-accent)` (button hover glow) → background lightening
- `0 0 10px rgba(239,68,68,.4)` (alert badge glow) → remove entirely
- `-4px 0 24px rgba(0,0,0,.4)` (side panel) → keep but reduce to `-2px 0 12px rgba(0,0,0,.2)`

### StatusBar / Nav

- **Active mode indicator:** Replace glowing pill with bottom-border accent (`2px solid var(--aegis-accent)`) and subtle background tint
- **Inactive tabs:** No background, muted text, on hover: warm bg3 background
- **Remove pill shape** from nav items — use 8px radius

### Cards

```css
.aegis-card {
  background: var(--aegis-card);
  border: 1px solid var(--aegis-border);
  border-radius: var(--aegis-radius-lg);  /* 16px */
  padding: 16px;
}
.aegis-card:hover {
  background: var(--aegis-card-hover);
  /* NO glow, NO shadow change */
}
```

### Buttons

Primary button should use a warm cream tone (Superhuman-inspired) on dark, and charcoal on light:

```css
/* Dark mode */
.btn-primary {
  background: #e9e5dd;       /* warm cream */
  color: #292827;             /* charcoal ink */
  border-radius: 8px;
  font-weight: 560;
  border: none;
}
.btn-primary:hover {
  background: #ddd8cf;       /* slightly darker cream */
}

/* Light mode */
[data-theme="light"] .btn-primary {
  background: #292827;       /* charcoal */
  color: #ffffff;
  border-radius: 8px;
}
```

Secondary/ghost buttons: transparent background, 1px border, accent text.

### Severity Badges

Replace pill-shaped (20px radius) badges with 8px-radius badges. Keep severity colors as backgrounds with white text. Remove any glow/shadow on hover.

### Scrollbars

Keep the custom 6px scrollbar but use the new warm border color for thumb.

---

## Layout: Minimal Changes

Per your direction, the layout stays. Three small refinements:

1. **Section gaps:** Increase gap between major sections from the current tight 1px borders to 8px spacing. Let panels breathe.
2. **Side panel width:** Keep 380px but add 16px internal padding (currently varies).
3. **Bottom panel max-height:** Keep 240px — works well for event feed density.

---

## Migration Strategy

The entire overhaul lives in **one file**: `web/frontend/src/index.css`. All design tokens are CSS custom properties, so changing them propagates everywhere. Component-level inline styles that reference `var(--aegis-*)` will pick up changes automatically.

### Phase 1: CSS Variables (~30 min)
Swap all `--aegis-*` values in `:root` and `[data-theme="light"]` blocks.

### Phase 2: Border Radius Normalization (~20 min)
Find-and-replace hardcoded radius values. Add `--aegis-radius-sm` and `--aegis-radius-lg` variables.

### Phase 3: Kill Glows (~15 min)
Remove all `box-shadow` glow declarations. Replace nav active state with border-bottom.

### Phase 4: Typography Weight (~10 min)
Add `font-weight: 450` to body, adjust heading weights.

### Phase 5: Button Reskin (~15 min)
Update `.nav-pill-active`, button styles, badge styles.

### Phase 6: Component Inline Style Audit (~30 min)
Some components use inline `style={{}}` with hardcoded colors. These need to be converted to use CSS variables or updated to new values.

**Total estimate: ~2 hours of implementation.**

---

## Visual Summary

```
BEFORE                              AFTER
─────────                           ─────────
Cold navy backgrounds (#0b0b12)  →  Warm charcoal (#141318)
Indigo accent (#6366f1)          →  Lavender glow (#cbb7fb)
6 different border radii         →  2 (8px, 16px)
Neon glow box-shadows            →  Border-based elevation
Pill-shaped badges/tabs          →  Subtly rounded (8px)
Cool gray muted text             →  Warm stone muted text
Standard font weight 400         →  Confident weight 450
Blue info color                  →  Lavender (unified accent)
Purple + cyan accent colors      →  Removed (lavender only)
```

---

## What This Does NOT Change

- App shell structure (StatusBar → mode → AlertTicker)
- Four-mode architecture (Monitor, Investigate, Hunt, Dashboard)
- Side panels and overlay panels
- Grid layouts (55fr/45fr monitor, 3fr/2fr hunt)
- Component logic or React architecture
- Font families (Inter + JetBrains Mono)
- Severity color *hues* (green→yellow→orange→red spectrum)
- Icon system
- Animation keyframes (pulse, skeleton loading)

---

Ready to implement when you say go.
