import { useState } from 'react'
import { useEventStore } from '../../stores/eventStore'

const CATEGORY_COLORS = {
  corporate: '#3b82f6',
  hotspot: '#f59e0b',
  residential: '#22c55e',
  mobile: '#a855f7',
  iot: '#ef4444',
  unknown: 'var(--aegis-muted)',
}

function RotationRow({ rotation }) {
  return (
    <div className="flex items-center gap-2 px-3 py-1.5 border-b"
         style={{ borderColor: 'var(--aegis-border)' }}>
      <div className="text-[11px] font-mono" style={{ color: 'var(--aegis-warning)' }}>
        {rotation.old_mac || '—'}
      </div>
      <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>→</span>
      <div className="text-[11px] font-mono" style={{ color: 'var(--aegis-accent)' }}>
        {rotation.new_mac || '—'}
      </div>
      <span className="text-[10px] ml-auto" style={{ color: 'var(--aegis-muted)' }}>
        {Math.round((rotation.confidence ?? 0) * 100)}% conf
      </span>
      <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>
        {rotation.timestamp ? new Date(rotation.timestamp * 1000).toLocaleTimeString() : ''}
      </span>
    </div>
  )
}

function ClusterCard({ cluster }) {
  const ssids = cluster.ssids ?? []
  const categories = cluster.categories ?? {}
  return (
    <div className="border-b px-3 py-2" style={{ borderColor: 'var(--aegis-border)' }}>
      <div className="flex items-center gap-2 mb-1">
        <span className="text-[11px] font-mono" style={{ color: 'var(--aegis-text)' }}>
          {cluster.representative_mac || cluster.cluster_id || '—'}
        </span>
        <span className="text-[10px] ml-auto" style={{ color: 'var(--aegis-muted)' }}>
          {cluster.mac_count ?? 0} MACs · {ssids.length} SSIDs
        </span>
      </div>

      {/* SSID list with category badges */}
      <div className="flex flex-wrap gap-1 mt-1">
        {ssids.slice(0, 8).map(ssid => {
          const cat = categories[ssid] || 'unknown'
          return (
            <span key={ssid} className="px-1.5 py-0.5 rounded text-[9px]"
                  style={{
                    background: `${CATEGORY_COLORS[cat] || CATEGORY_COLORS.unknown}20`,
                    color: CATEGORY_COLORS[cat] || CATEGORY_COLORS.unknown,
                    border: `1px solid ${CATEGORY_COLORS[cat] || CATEGORY_COLORS.unknown}40`,
                  }}>
              {ssid}
            </span>
          )
        })}
        {ssids.length > 8 && (
          <span className="text-[9px] px-1" style={{ color: 'var(--aegis-muted)' }}>
            +{ssids.length - 8} more
          </span>
        )}
      </div>

      {/* Similarity score */}
      {cluster.similarity != null && (
        <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
          Jaccard similarity: {(cluster.similarity * 100).toFixed(0)}%
        </div>
      )}
    </div>
  )
}

export function ProbeIntelPanel() {
  const data = useEventStore(s => s.probeIntel)
  const [tab, setTab] = useState('rotations')

  const clusters = data?.clusters ?? []
  const rotations = data?.rotations ?? []
  const stats = data?.stats ?? {}

  return (
    <div className="flex flex-col h-full">
      {/* Stats header */}
      <div className="flex items-center gap-4 px-3 py-2 border-b"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg3)' }}>
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>
          PROBE INTELLIGENCE
        </span>
        <div className="flex gap-3 ml-auto text-[10px]">
          <span style={{ color: 'var(--aegis-text)' }}>
            Clients: <b>{stats.total_clients ?? 0}</b>
          </span>
          <span style={{ color: 'var(--aegis-warning)' }}>
            Rotations: <b>{stats.rotations_detected ?? rotations.length}</b>
          </span>
          <span style={{ color: 'var(--aegis-accent)' }}>
            Clusters: <b>{stats.clusters ?? clusters.length}</b>
          </span>
        </div>
      </div>

      {/* Sub-tabs */}
      <div className="flex gap-1 px-3 py-1 border-b"
           style={{ borderColor: 'var(--aegis-border)' }}>
        {['rotations', 'clusters'].map(t => (
          <button key={t}
                  onClick={() => setTab(t)}
                  className="px-2 py-0.5 rounded text-[10px] font-medium"
                  style={{
                    background: tab === t ? 'var(--aegis-accent)' : 'transparent',
                    color: tab === t ? '#fff' : 'var(--aegis-muted)',
                  }}>
            {t === 'rotations' ? 'MAC Rotations' : 'Probe Clusters'}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto">
        {tab === 'rotations' ? (
          rotations.length === 0 ? (
            <div className="flex items-center justify-center h-full text-[11px]"
                 style={{ color: 'var(--aegis-muted)' }}>
              No MAC rotations detected yet
            </div>
          ) : (
            rotations.map((r, i) => <RotationRow key={i} rotation={r} />)
          )
        ) : (
          clusters.length === 0 ? (
            <div className="flex items-center justify-center h-full text-[11px]"
                 style={{ color: 'var(--aegis-muted)' }}>
              No probe clusters formed yet
            </div>
          ) : (
            clusters.map((c, i) => <ClusterCard key={c.cluster_id || i} cluster={c} />)
          )
        )}
      </div>
    </div>
  )
}
