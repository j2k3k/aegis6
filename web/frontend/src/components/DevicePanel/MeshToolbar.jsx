/**
 * MeshGraph toolbar — zoom controls, legend/minimap toggles, threat focus, labels.
 * All icons are inline SVGs — no emoji.
 */

// Inline SVG icon components (12x12)
const IconTarget = ({ color }) => (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round">
    <circle cx="12" cy="12" r="10" /><circle cx="12" cy="12" r="6" /><circle cx="12" cy="12" r="2" fill={color} />
  </svg>
)

const IconFit = ({ color }) => (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M3 8V5a2 2 0 012-2h3" /><path d="M16 3h3a2 2 0 012 2v3" />
    <path d="M21 16v3a2 2 0 01-2 2h-3" /><path d="M8 21H5a2 2 0 01-2-2v-3" />
  </svg>
)

const IconReset = ({ color }) => (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M3 12a9 9 0 019-9 9.75 9.75 0 016.74 2.74L21 8" /><path d="M21 3v5h-5" />
    <path d="M21 12a9 9 0 01-9 9 9.75 9.75 0 01-6.74-2.74L3 16" /><path d="M3 21v-5h5" />
  </svg>
)

const IconLabel = ({ color }) => (
  <svg width="12" height="12" viewBox="0 0 24 24" fill={color} stroke="none">
    <path d="M5 19h3.5l1-3h5l1 3H19L13.5 5h-3L5 19zm5.5-5.5L12 9l1.5 4.5h-3z" />
  </svg>
)

const IconLegend = ({ color }) => (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round">
    <circle cx="12" cy="12" r="10" /><circle cx="12" cy="12" r="4" />
    <line x1="12" y1="2" x2="12" y2="5" /><line x1="12" y1="19" x2="12" y2="22" />
    <line x1="2" y1="12" x2="5" y2="12" /><line x1="19" y1="12" x2="22" y2="12" />
  </svg>
)

const IconMinimap = ({ color }) => (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
    <rect x="3" y="3" width="18" height="18" rx="2" />
    <rect x="12" y="12" width="7" height="7" rx="1" fill={color} fillOpacity="0.3" />
  </svg>
)

export function MeshToolbar({
  canvasW, canvasH, setViewBox,
  showLegend, setShowLegend,
  showMinimap, setShowMinimap,
  threatFocus, setThreatFocus,
  showLabels, setShowLabels,
  fitToView,
}) {
  const btnBase = "flex items-center gap-1 px-2 py-1 text-[10px] rounded font-medium"
  const offStyle = { background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }
  const onStyle = (color) => ({
    background: color || 'var(--aegis-accent)',
    color: 'var(--aegis-on-color)',
    border: `1px solid ${color || 'var(--aegis-accent)'}`,
  })

  return (
    <div className="absolute top-2 right-2 z-10 flex gap-1">
      <button onClick={() => setThreatFocus(v => !v)}
              className={btnBase}
              style={threatFocus ? onStyle('#ef4444') : offStyle}
              title="Show only threats and their 1-hop neighbors">
        <IconTarget color={threatFocus ? 'var(--aegis-on-color)' : 'var(--aegis-muted)'} />
        <span>{threatFocus ? 'Threats' : 'Focus'}</span>
      </button>

      <button onClick={fitToView}
              className={btnBase}
              style={offStyle}
              title="Fit all nodes in view">
        <IconFit color="var(--aegis-muted)" />
        <span>Fit</span>
      </button>

      <button onClick={() => setViewBox({ x: 0, y: 0, w: canvasW, h: canvasH })}
              className={btnBase}
              style={offStyle}
              title="Reset zoom">
        <IconReset color="var(--aegis-muted)" />
        <span>Reset</span>
      </button>

      <button onClick={() => setShowLabels(v => !v)}
              className={btnBase}
              style={showLabels ? onStyle() : offStyle}
              title="Toggle node labels">
        <IconLabel color={showLabels ? 'var(--aegis-on-color)' : 'var(--aegis-muted)'} />
      </button>

      <button onClick={() => setShowLegend(v => !v)}
              className={btnBase}
              style={showLegend ? onStyle() : offStyle}
              title="Toggle legend">
        <IconLegend color={showLegend ? 'var(--aegis-on-color)' : 'var(--aegis-muted)'} />
      </button>

      <button onClick={() => setShowMinimap(v => !v)}
              className={btnBase}
              style={showMinimap ? onStyle() : offStyle}
              title="Toggle minimap">
        <IconMinimap color={showMinimap ? 'var(--aegis-on-color)' : 'var(--aegis-muted)'} />
      </button>
    </div>
  )
}
