/**
 * MeshGraph minimap — birds-eye overview with click-to-navigate.
 */
import { MINIMAP_W, MINIMAP_H, EDGE_COLORS } from './meshGraphUtils'

export function MeshMinimap({ positioned, edges, nodeMap, vb, fullExtent, onMinimapClick }) {
  return (
    <div className="absolute bottom-2 right-2 z-10 rounded overflow-hidden cursor-crosshair"
         style={{
           width: MINIMAP_W, height: MINIMAP_H,
           background: 'var(--aegis-bg2)',
           border: '1px solid var(--aegis-border)',
           opacity: 0.85,
         }}
         onClick={onMinimapClick}
         role="navigation"
         aria-label="Graph minimap">
      <svg width={MINIMAP_W} height={MINIMAP_H}
           viewBox={`${fullExtent.x} ${fullExtent.y} ${fullExtent.w} ${fullExtent.h}`}
           preserveAspectRatio="xMidYMid meet">
        {/* Edges */}
        {edges.map((e, i) => {
          const s = nodeMap[e.source]
          const t = nodeMap[e.target]
          if (!s || !t) return null
          return (
            <line key={`mm-e-${i}`}
                  x1={s.x} y1={s.y} x2={t.x} y2={t.y}
                  stroke={EDGE_COLORS[e.type] || 'var(--aegis-muted)'}
                  strokeWidth={3} opacity={0.4} />
          )
        })}
        {/* Nodes */}
        {positioned.map(n => (
          <circle key={`mm-${n.id}`} cx={n.x} cy={n.y} r={6}
                  fill="var(--aegis-accent)" opacity={0.7} />
        ))}
        {/* Viewport indicator */}
        <rect x={vb.x} y={vb.y} width={vb.w} height={vb.h}
              fill="var(--aegis-accent)" fillOpacity={0.08}
              stroke="var(--aegis-accent)" strokeWidth={2} strokeOpacity={0.6} />
      </svg>
    </div>
  )
}
