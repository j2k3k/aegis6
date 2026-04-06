/**
 * MeshGraph legend overlay — shows edge type explanations and interaction hints.
 * Draggable and collapsible via DraggablePanel.
 */
import { EDGE_COLORS } from './meshGraphUtils'
import { DraggablePanel } from './DraggablePanel'

export function MeshLegend({ edgeTypes }) {
  return (
    <DraggablePanel title="Legend" defaultPos={{ x: 8, y: 8 }}>
      <div className="text-[9px] flex flex-col gap-0.5">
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
    </DraggablePanel>
  )
}
