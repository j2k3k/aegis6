import { useEventStore } from '../../stores/eventStore'

function confBar(confidence) {
  const pct = Math.round((confidence ?? 0) * 100)
  const color = pct >= 70 ? 'var(--aegis-success)' : pct >= 40 ? 'var(--aegis-warning)' : 'var(--aegis-muted)'
  return (
    <div className="flex items-center gap-1.5">
      <div style={{
        width: 40, height: 3, borderRadius: 2,
        background: 'var(--aegis-border)',
      }}>
        <div style={{
          width: `${pct}%`, height: '100%', borderRadius: 2,
          background: color,
        }} />
      </div>
      <span className="text-[9px]" style={{ color }}>{pct}%</span>
    </div>
  )
}

function ClusterRow({ cluster }) {
  const macs = cluster.macs ?? []
  return (
    <div className="border-b px-3 py-2" style={{ borderColor: 'var(--aegis-border)' }}>
      {/* Header */}
      <div className="flex items-center gap-2 mb-1">
        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded"
              style={{
                background: 'var(--aegis-accent)20',
                color: 'var(--aegis-accent)',
                border: '1px solid var(--aegis-accent)40',
              }}>
          {cluster.cluster_id || '—'}
        </span>
        <div className="ml-auto flex items-center gap-3">
          {confBar(cluster.confidence)}
          <span className="text-[10px]" style={{ color: 'var(--aegis-warning)' }}>
            {cluster.rotation_count ?? 0} rot
          </span>
        </div>
      </div>

      {/* MAC list */}
      <div className="flex flex-wrap gap-1 mt-1">
        {macs.slice(0, 10).map(mac => (
          <span key={mac} className="font-mono text-[9px] px-1 py-0.5 rounded"
                style={{
                  background: 'var(--aegis-bg)',
                  color: 'var(--aegis-text)',
                  border: '1px solid var(--aegis-border)',
                }}>
            {mac}
          </span>
        ))}
        {macs.length > 10 && (
          <span className="text-[9px] px-1" style={{ color: 'var(--aegis-muted)' }}>
            +{macs.length - 10} more
          </span>
        )}
      </div>

      {/* Payload hash + timestamps */}
      <div className="flex items-center gap-3 mt-1 text-[9px]" style={{ color: 'var(--aegis-muted)' }}>
        {cluster.payload_hash && (
          <span>Payload: {cluster.payload_hash}</span>
        )}
        {cluster.first_seen && (
          <span>First: {new Date(cluster.first_seen * 1000).toLocaleTimeString()}</span>
        )}
        {cluster.last_seen && (
          <span>Last: {new Date(cluster.last_seen * 1000).toLocaleTimeString()}</span>
        )}
      </div>
    </div>
  )
}

export function BLEClusterPanel() {
  const data = useEventStore(s => s.bleClusters)
  const clusters = data?.clusters ?? []
  const stats = data?.stats ?? {}

  return (
    <div className="flex flex-col h-full">
      {/* Stats header */}
      <div className="flex items-center gap-4 px-3 py-2 border-b"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg3)' }}>
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>
          BLE IDENTITY CLUSTERING
        </span>
        <div className="flex gap-3 ml-auto text-[10px]">
          <span style={{ color: 'var(--aegis-text)' }}>
            Fingerprints: <b>{stats.active_fingerprints ?? 0}</b>
          </span>
          <span style={{ color: 'var(--aegis-accent)' }}>
            Clusters: <b>{stats.clusters ?? clusters.length}</b>
          </span>
          <span style={{ color: 'var(--aegis-warning)' }}>
            Tracked: <b>{stats.total_macs_clustered ?? 0}</b>
          </span>
        </div>
      </div>

      {/* Cluster list */}
      <div className="flex-1 overflow-auto">
        {clusters.length === 0 ? (
          <div className="flex items-center justify-center h-full text-[11px]"
               style={{ color: 'var(--aegis-muted)' }}>
            No BLE identity clusters formed yet
          </div>
        ) : (
          clusters.map((cluster, i) => (
            <ClusterRow key={cluster.cluster_id || i} cluster={cluster} />
          ))
        )}
      </div>
    </div>
  )
}
