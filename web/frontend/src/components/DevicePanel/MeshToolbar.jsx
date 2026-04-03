/**
 * MeshGraph toolbar — zoom controls, legend/minimap toggles.
 */

export function MeshToolbar({ canvasW, canvasH, setViewBox, showLegend, setShowLegend, showMinimap, setShowMinimap, fitToView }) {
  return (
    <div className="absolute top-2 right-2 z-10 flex gap-1">
      <button onClick={fitToView}
              className="px-2 py-1 text-[10px] rounded font-medium"
              style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}
              aria-label="Fit all nodes in view"
              title="Fit all nodes in view">
        ⊞ Fit
      </button>
      <button onClick={() => setViewBox({ x: 0, y: 0, w: canvasW, h: canvasH })}
              className="px-2 py-1 text-[10px] rounded font-medium"
              style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}
              aria-label="Reset zoom"
              title="Reset zoom">
        ↺ Reset
      </button>
      <button onClick={() => setShowLegend(v => !v)}
              className="px-2 py-1 text-[10px] rounded font-medium"
              style={{
                background: showLegend ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                color: showLegend ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                border: '1px solid var(--aegis-border)',
              }}
              aria-label="Toggle legend"
              aria-pressed={showLegend}
              title="Toggle legend">
        ◎
      </button>
      <button onClick={() => setShowMinimap(v => !v)}
              className="px-2 py-1 text-[10px] rounded font-medium"
              style={{
                background: showMinimap ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                color: showMinimap ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                border: '1px solid var(--aegis-border)',
              }}
              aria-label="Toggle minimap"
              aria-pressed={showMinimap}
              title="Toggle minimap">
        ⊡
      </button>
    </div>
  )
}
