/**
 * MeshGraph legend overlay — shows edge type explanations and interaction hints.
 * Draggable and collapsible via DraggablePanel.
 */
import { EDGE_COLORS, EDGE_DASH } from './meshGraphUtils'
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
            <svg width="14" height="4" viewBox="0 0 14 4">
              <line x1="0" y1="2" x2="14" y2="2" stroke={EDGE_COLORS.cluster} strokeWidth="2" />
            </svg>
            <span style={{ color: 'var(--aegis-text)' }}>Fingerprint cluster <span style={{ color: 'var(--aegis-muted)' }}>(solid)</span></span>
          </div>
        )}
        {edgeTypes.has('chain') && (
          <div className="flex items-center gap-1.5">
            <svg width="14" height="4" viewBox="0 0 14 4">
              <line x1="0" y1="2" x2="14" y2="2" stroke={EDGE_COLORS.chain} strokeWidth="2" strokeDasharray={EDGE_DASH.chain} />
            </svg>
            <span style={{ color: 'var(--aegis-text)' }}>Detected chain <span style={{ color: 'var(--aegis-muted)' }}>(dashed)</span></span>
          </div>
        )}
        {edgeTypes.has('multi_bssid') && (
          <div className="flex items-center gap-1.5">
            <svg width="14" height="4" viewBox="0 0 14 4">
              <line x1="0" y1="2" x2="14" y2="2" stroke={EDGE_COLORS.multi_bssid} strokeWidth="2" strokeDasharray={EDGE_DASH.multi_bssid} />
            </svg>
            <span style={{ color: 'var(--aegis-text)' }}>Multi-BSSID <span style={{ color: 'var(--aegis-muted)' }}>(dotted)</span></span>
          </div>
        )}
        <div className="flex items-center gap-1.5 mt-0.5">
          <svg width="10" height="10" viewBox="0 0 10 10">
            <polygon points="5,0 10,5 5,10 0,5" fill="#facc15" />
          </svg>
          <span style={{ color: 'var(--aegis-text)' }}>Gateway node</span>
        </div>
        <div className="flex items-center gap-1.5">
          <svg width="14" height="6" viewBox="0 0 14 6">
            <line x1="0" y1="3" x2="14" y2="3" stroke="var(--aegis-muted)" strokeWidth="1" />
            <line x1="0" y1="1" x2="14" y2="1" stroke="var(--aegis-muted)" strokeWidth="3" opacity="0.5" />
          </svg>
          <span style={{ color: 'var(--aegis-text)' }}>Thicker = higher confidence</span>
        </div>
        <div className="mt-1 pt-1" style={{ borderTop: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          Scroll to zoom · Drag background to pan · Drag nodes to reposition
        </div>
      </div>
    </DraggablePanel>
  )
}
