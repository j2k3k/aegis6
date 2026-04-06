/**
 * MeshGraph legend overlay — shows edge type explanations and interaction hints.
 */
import { EDGE_COLORS } from './meshGraphUtils'

export function MeshLegend({ edgeTypes }) {
  return (
    <div className="absolute bottom-2 left-2 z-10 px-2 py-1.5 rounded text-[9px]"
         style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)', opacity: 0.9 }}>
      <div className="font-bold mb-1" style={{ color: 'var(--aegis-muted)', fontSize: '10px' }}>Legend</div>
      <div className="flex flex-col gap-0.5">
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full" style={{ background: 'var(--aegis-accent)' }} />
          <span style={{ color: 'var(--aegis-text)' }}>Device node</span>
        </div>
        {edgeTypes.has('cluster') && (
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-0.5" style={{ background: EDGE_COLORS.cluster }} />
            <span style={{ color: 'var(--aegis-text)' }}>Fingerprint cluster</span>
          </div>
        )}
        {edgeTypes.has('chain') && (
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-0.5" style={{ background: EDGE_COLORS.chain }} />
            <span style={{ color: 'var(--aegis-text)' }}>Detected chain</span>
          </div>
        )}
        {edgeTypes.has('multi_bssid') && (
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-0.5" style={{ background: EDGE_COLORS.multi_bssid }} />
            <span style={{ color: 'var(--aegis-text)' }}>Multi-BSSID</span>
          </div>
        )}
      </div>
      <div className="flex items-center gap-1.5 mt-0.5">
        <svg width="10" height="10" viewBox="0 0 10 10">
          <polygon points="5,0 10,5 5,10 0,5" fill="#facc15" />
        </svg>
        <span style={{ color: 'var(--aegis-text)' }}>Gateway node</span>
      </div>
      <div className="flex items-center gap-1.5">
        <span style={{ color: 'var(--aegis-muted)', fontSize: 8 }}>━━</span>
        <span style={{ color: 'var(--aegis-text)' }}>Edge width = confidence</span>
      </div>
      <div className="mt-1 pt-1" style={{ borderTop: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
        Scroll to zoom · Drag background to pan · Drag nodes to reposition
      </div>
    </div>
  )
}
