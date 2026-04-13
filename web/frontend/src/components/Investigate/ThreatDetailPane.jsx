import { useMemo } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { filterChainsByMac, filterAlertsByMac, filterLinksByMac, filterClustersByMac, filterRotationsByMac } from '../../utils/investigateFilters'
import { SEVERITY_COLORS, TEMPLATE_LABELS } from '../../utils/threatConstants'
import { formatAbsoluteTime } from '../../utils/formatTime'
import { SeverityBadge } from '../shared/SeverityBadge'
import { DeauthStats } from '../DevicePanel/DetailWidgets'
import { MacAddress } from '../shared/MacAddress'

/**
 * Deep-dive threat tab: chains, alerts, associations, cross-protocol, identity, deauth.
 */
export function ThreatDetailPane({ target, onNavigate }) {
  const attackChains = useEventStore(s => s.attackChains)
  const alerts = useEventStore(s => s.alerts)
  const crossProtocol = useEventStore(s => s.crossProtocol)
  const bleClusters = useEventStore(s => s.bleClusters)
  const probeIntel = useEventStore(s => s.probeIntel)
  const detail = useDeviceStore(s => s.selectedDetail)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const riskScores = useDeviceStore(s => s.riskScores)

  const mac = target.id
  const chains = filterChainsByMac(attackChains, mac)
  const entityAlerts = filterAlertsByMac(alerts, mac)
  const entityLinks = filterLinksByMac(crossProtocol, mac)
  const entityClusters = filterClustersByMac(bleClusters, mac)
  const entityRotations = filterRotationsByMac(probeIntel, mac)
  const deauth = detail?.deauth_stats

  // Risk factors from scoring engine (SSE stream or detail API fallback)
  const riskEntry = useMemo(() => {
    const upper = mac?.toUpperCase()
    const fromStream = riskScores.find(r => r.bssid?.toUpperCase() === upper)
    if (fromStream?.factors?.length) return fromStream
    // Fallback: detail API always includes risk with factors
    return detail?.risk || fromStream || null
  }, [riskScores, mac, detail])
  const factors = riskEntry?.factors ?? []

  // Associated / connected devices
  const associations = detail?.associations ?? detail?.clients ?? []

  const hasData = chains.length > 0 || entityAlerts.length > 0 || associations.length > 0 ||
    entityLinks.length > 0 || entityClusters.length > 0 || entityRotations.length > 0 ||
    factors.length > 0 ||
    (deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0 || deauth.rate_15m > 0))

  return (
    <div>
      {/* Full chain step visualization */}
      {chains.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">Attack Chain Detail</h3>
          {chains.map(chain => (
            <ChainStepViz key={chain.chain_id || chain.template} chain={chain} />
          ))}
        </div>
      )}

      {/* Risk scoring factors */}
      {factors.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title flex items-center gap-2">
            Risk Factors
            {riskEntry && (
              <span className="text-xs font-bold px-1.5 py-0.5 rounded"
                    style={{
                      background: riskEntry.level === 'critical' ? '#ef444433' : riskEntry.level === 'high' ? '#f9731633' : '#eab30833',
                      color: riskEntry.level === 'critical' ? '#ef4444' : riskEntry.level === 'high' ? '#f97316' : '#eab308',
                    }}>
                Score: {riskEntry.score} ({riskEntry.level})
              </span>
            )}
          </h3>
          <div style={{ maxHeight: 400, overflowY: 'auto' }}>
            {factors
              .sort((a, b) => Math.abs(b.points) - Math.abs(a.points))
              .map((f, i) => (
              <div key={i}
                   className="flex items-center gap-2 py-1.5 border-b text-[11px]"
                   style={{ borderColor: 'var(--aegis-border)' }}>
                <span className="shrink-0 font-mono font-bold text-[11px] w-10 text-right"
                      style={{ color: f.points > 0 ? '#ef4444' : '#22c55e' }}>
                  {f.points > 0 ? '+' : ''}{f.points}
                </span>
                <span style={{ color: 'var(--aegis-text)' }}>{f.reason}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Complete alert timeline for this entity */}
      {entityAlerts.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">All Alerts ({entityAlerts.length})</h3>
          <div style={{ maxHeight: 400, overflowY: 'auto' }}>
            {entityAlerts.map((alert, i) => (
              <AlertRow key={i} alert={alert} onNavigate={onNavigate} />
            ))}
          </div>
        </div>
      )}

      {/* Associated / connected devices */}
      {associations.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">Associated Devices ({associations.length})</h3>
          <div style={{ maxHeight: 300, overflowY: 'auto' }}>
            {associations.map((assoc, i) => {
              const assocMac = typeof assoc === 'string' ? assoc : (assoc.mac || assoc.bssid)
              const assocDev = wifiDevices.find(d => (d.bssid || d.mac)?.toUpperCase() === assocMac?.toUpperCase())
              return (
                <div key={i}
                     className="flex items-center gap-2 py-1.5 border-b text-[11px] cursor-pointer"
                     style={{ borderColor: 'var(--aegis-border)' }}
                     onClick={() => onNavigate('device', assocMac)}>
                  <MacAddress mac={assocMac} clickable={false} />
                  {assocDev?.custom_name && (
                    <span style={{ color: 'var(--aegis-text)', fontWeight: 500 }}>{assocDev.custom_name}</span>
                  )}
                  {assocDev?.ssid && assocDev.ssid !== 'Hidden' && (
                    <span style={{ color: 'var(--aegis-muted)' }}>{assocDev.ssid}</span>
                  )}
                  <span style={{ color: 'var(--aegis-clickable)', marginLeft: 'auto', fontSize: 10 }}>Investigate →</span>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Cross-protocol links (WiFi ↔ BLE) */}
      {entityLinks.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">Cross-Protocol Links ({entityLinks.length})</h3>
          {entityLinks.map((link, i) => {
            const otherMac = link.wifi_mac?.toUpperCase() === mac.toUpperCase() ? link.ble_mac : link.wifi_mac
            return (
              <div key={i}
                   className="flex items-center gap-2 py-1.5 border-b text-[11px] cursor-pointer"
                   style={{ borderColor: 'var(--aegis-border)' }}
                   onClick={() => onNavigate('device', otherMac)}>
                <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                      style={{ background: 'var(--aegis-cyan)', color: 'var(--aegis-on-color)' }}>
                  {link.wifi_mac?.toUpperCase() === mac.toUpperCase() ? 'BLE' : 'WiFi'}
                </span>
                <MacAddress mac={otherMac} clickable={false} />
                <span style={{ color: 'var(--aegis-muted)' }}>
                  confidence: {Math.round((link.confidence ?? 0) * 100)}%
                </span>
                <span style={{ color: 'var(--aegis-clickable)', marginLeft: 'auto', fontSize: 10 }}>Investigate →</span>
              </div>
            )
          })}
        </div>
      )}

      {/* BLE Clusters */}
      {entityClusters.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">BLE Clusters ({entityClusters.length})</h3>
          {entityClusters.map((cluster, i) => (
            <div key={i} className="py-1.5 border-b text-[11px]" style={{ borderColor: 'var(--aegis-border)' }}>
              <span style={{ color: 'var(--aegis-text)', fontWeight: 500 }}>
                Cluster: {(cluster.macs ?? []).length} devices
              </span>
              <div className="flex flex-wrap gap-1 mt-1">
                {(cluster.macs ?? []).map((m, j) => (
                  <span key={j}
                        className="px-1 rounded text-[9px] cursor-pointer"
                        style={{ background: 'var(--aegis-bg3)', color: m.toUpperCase() === mac.toUpperCase() ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)' }}
                        onClick={() => m.toUpperCase() !== mac.toUpperCase() && onNavigate('device', m)}>
                    {m.slice(-8).toUpperCase()}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Identity Rotations (MAC randomization detected) */}
      {entityRotations.length > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">Identity Rotations ({entityRotations.length})</h3>
          {entityRotations.map((rot, i) => (
            <div key={i}
                 className="flex items-center gap-2 py-1.5 border-b text-[11px]"
                 style={{ borderColor: 'var(--aegis-border)' }}>
              <MacAddress mac={rot.old_mac} clickable={false} />
              <span style={{ color: 'var(--aegis-muted)' }}>→</span>
              <MacAddress mac={rot.new_mac} clickable={false} />
              {rot.confidence && (
                <span style={{ color: 'var(--aegis-muted)' }}>
                  ({Math.round(rot.confidence * 100)}%)
                </span>
              )}
              {rot.timestamp && (
                <span style={{ color: 'var(--aegis-muted)', marginLeft: 'auto' }}>
                  {formatAbsoluteTime(rot.timestamp)}
                </span>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Deauth deep stats */}
      {deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0 || deauth.rate_15m > 0) && (
        <div className="card">
          <h3 className="card-title">Deauth Activity</h3>
          <DeauthStats stats={deauth} />
        </div>
      )}

      {!hasData && (
        <div className="card quiet">
          <p className="empty-state">No threat data for this device</p>
        </div>
      )}
    </div>
  )
}

function ChainStepViz({ chain }) {
  const label = TEMPLATE_LABELS[chain.template] || chain.template || 'Unknown'
  const severity = chain.severity || 'medium'
  const steps = chain.steps || []

  return (
    <div className="mb-4">
      <div className="flex items-center gap-2 mb-2">
        <SeverityBadge severity={severity} size="xs" />
        <span className="text-xs font-medium" style={{ color: 'var(--aegis-text)' }}>{label}</span>
      </div>
      <div className="flex items-start gap-1">
        {steps.map((step, i) => (
          <StepDot key={i} step={step} index={i} total={steps.length} />
        ))}
      </div>
    </div>
  )
}

function StepDot({ step, index, total }) {
  const filled = step.matched
  return (
    <div className="flex flex-col items-center" style={{ minWidth: 48 }}>
      <div style={{
        width: 10, height: 10, borderRadius: '50%',
        background: filled ? 'var(--aegis-accent)' : 'var(--aegis-border)',
        border: filled ? 'none' : '1px solid var(--aegis-muted)',
      }} />
      {index < total - 1 && (
        <div style={{
          width: 2, height: 12,
          background: filled ? 'var(--aegis-accent)' : 'var(--aegis-border)',
          margin: '2px 0',
        }} />
      )}
      <div className="text-[9px] text-center mt-0.5" style={{
        color: filled ? 'var(--aegis-text)' : 'var(--aegis-muted)',
      }}>
        {step.label || step.event_type || `Step ${index + 1}`}
      </div>
    </div>
  )
}

function AlertRow({ alert, onNavigate }) {
  const severity = (alert.severity || 'medium').toLowerCase()
  return (
    <div className="flex items-center gap-2 py-1.5 border-b text-[11px]"
         style={{ borderColor: 'var(--aegis-border)' }}>
      <SeverityBadge severity={severity} size="xs" />
      <span style={{ color: 'var(--aegis-text)' }}>
        {alert.anomaly_type?.replace(/_/g, ' ')}
      </span>
      <span style={{ color: 'var(--aegis-muted)', flex: 1 }}>
        {alert.details || ''}
      </span>
      <span style={{ color: 'var(--aegis-muted)' }}>
        {formatAbsoluteTime(alert.timestamp)}
      </span>
    </div>
  )
}
