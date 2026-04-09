import { MacAddress } from '../shared/MacAddress'

/**
 * Identity graph card: cross-protocol links, BLE clusters, probe rotations.
 * Answers: "Is this device hiding behind multiple identities?"
 *
 * Every MAC in this card is clickable -- clicking pushes onto investigate stack.
 */
export function IdentityGraphCard({ links, clusters, rotations, onNavigate }) {
  const hasData = links.length > 0 || clusters.length > 0 || rotations.length > 0

  if (!hasData) {
    return (
      <div className="card identity-graph-card quiet">
        <h3 className="card-title">Identity Graph</h3>
        <p className="empty-state">No multi-identity signals detected</p>
      </div>
    )
  }

  return (
    <div className="card identity-graph-card">
      <h3 className="card-title">Identity Graph</h3>

      {links.length > 0 && (
        <div className="mb-3">
          <h4 className="text-[11px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
            Cross-Protocol Links
          </h4>
          {links.map((link, i) => (
            <CrossProtocolRow key={i} link={link} onNavigate={onNavigate} />
          ))}
        </div>
      )}

      {clusters.length > 0 && (
        <div className="mb-3">
          <h4 className="text-[11px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
            BLE Clusters
          </h4>
          {clusters.map((cluster, i) => (
            <BLEClusterRow key={i} cluster={cluster} onNavigate={onNavigate} />
          ))}
        </div>
      )}

      {rotations.length > 0 && (
        <div className="mb-3">
          <h4 className="text-[11px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
            MAC Rotations
          </h4>
          {rotations.map((rot, i) => (
            <ProbeRotationRow key={i} rotation={rot} onNavigate={onNavigate} />
          ))}
        </div>
      )}
    </div>
  )
}

function CrossProtocolRow({ link, onNavigate }) {
  const confidence = link.confidence != null ? Math.round(link.confidence * 100) : null

  return (
    <div className="flex items-center gap-2 py-1 text-[11px]">
      <span className="text-[9px] px-1 py-0.5 rounded"
            style={{ background: 'var(--aegis-info)20', color: 'var(--aegis-info)', border: '1px solid var(--aegis-info)30' }}>
        WiFi
      </span>
      <MacAddress mac={link.wifi_mac} compact clickable onNavigate={onNavigate} />
      <span style={{ color: 'var(--aegis-muted)' }}>
        {confidence != null ? `--${confidence}%--` : '--'}
      </span>
      <span className="text-[9px] px-1 py-0.5 rounded"
            style={{ background: 'var(--aegis-purple)20', color: 'var(--aegis-purple)', border: '1px solid var(--aegis-purple)30' }}>
        BLE
      </span>
      <MacAddress mac={link.ble_mac} compact clickable onNavigate={onNavigate} />
    </div>
  )
}

function BLEClusterRow({ cluster, onNavigate }) {
  const macs = cluster.macs || []
  return (
    <div className="py-1">
      <div className="text-[10px] mb-1" style={{ color: 'var(--aegis-muted)' }}>
        {cluster.cluster_id || 'Cluster'} -- {macs.length} MACs, {cluster.rotation_count ?? 0} rotations
      </div>
      <div className="flex flex-wrap gap-1">
        {macs.map((mac, i) => (
          <MacAddress key={i} mac={mac} compact clickable onNavigate={onNavigate} />
        ))}
      </div>
    </div>
  )
}

function ProbeRotationRow({ rotation, onNavigate }) {
  const confidence = rotation.confidence != null ? Math.round(rotation.confidence * 100) : null

  return (
    <div className="flex items-center gap-2 py-1 text-[11px]">
      <MacAddress mac={rotation.old_mac} compact clickable onNavigate={onNavigate} />
      <span style={{ color: 'var(--aegis-muted)' }}>-&gt;</span>
      <MacAddress mac={rotation.new_mac} compact clickable onNavigate={onNavigate} />
      {confidence != null && (
        <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
          {confidence}% conf
        </span>
      )}
    </div>
  )
}
