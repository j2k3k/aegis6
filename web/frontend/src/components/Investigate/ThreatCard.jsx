import { MacAddress } from '../shared/MacAddress'
import { DeauthStats } from '../DevicePanel/DetailWidgets'
import { SEVERITY_COLORS, TEMPLATE_LABELS } from '../../utils/threatConstants'
import { formatRelativeTime } from '../../utils/formatTime'

/**
 * Threat card: attack chains + recent alerts + deauth activity.
 * Answers: "Is this device a threat, and how bad?"
 */
export function ThreatCard({ chains, alerts, deauth, totalAlertCount, onNavigate }) {
  const hasThreats = chains.length > 0 || alerts.length > 0 ||
    (deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0))

  if (!hasThreats) {
    return (
      <div className="card threat-card quiet">
        <h3 className="card-title">Threat Assessment</h3>
        <p className="empty-state">No threat indicators detected</p>
      </div>
    )
  }

  return (
    <div className="card threat-card">
      <h3 className="card-title">Threat Assessment</h3>

      {chains.length > 0 && (
        <div className="mb-3">
          <h4 className="text-[11px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
            Active Attack Chains
          </h4>
          {chains.map(chain => (
            <ChainProgressBar key={chain.chain_id || chain.template} chain={chain} />
          ))}
        </div>
      )}

      {alerts.length > 0 && (
        <div className="mb-3">
          <h4 className="text-[11px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
            Recent Alerts ({totalAlertCount} total)
          </h4>
          {alerts.map((alert, i) => (
            <CompactAlert key={i} alert={alert} onNavigate={onNavigate} />
          ))}
        </div>
      )}

      {deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0) && (
        <DeauthStats stats={deauth} />
      )}
    </div>
  )
}

function ChainProgressBar({ chain }) {
  const label = TEMPLATE_LABELS[chain.template] || chain.template || 'Unknown'
  const severity = chain.severity || 'medium'
  const matched = chain.steps_matched ?? 0
  const total = chain.steps_total ?? 1
  const pct = Math.round((matched / total) * 100)

  return (
    <div className="mb-2">
      <div className="flex items-center gap-2 mb-1">
        <span className="px-1 py-0.5 rounded text-[9px] font-bold"
              style={{ background: SEVERITY_COLORS[severity], color: '#fff' }}>
          {severity.toUpperCase()}
        </span>
        <span className="text-[11px] font-medium" style={{ color: 'var(--aegis-text)' }}>
          {label}
        </span>
        <span className="text-[10px] ml-auto" style={{ color: 'var(--aegis-muted)' }}>
          {matched}/{total} steps
        </span>
      </div>
      <div style={{ height: 4, borderRadius: 2, background: 'var(--aegis-border)' }}>
        <div style={{
          width: `${pct}%`, height: '100%', borderRadius: 2,
          background: SEVERITY_COLORS[severity],
          transition: 'width 0.3s',
        }} />
      </div>
    </div>
  )
}

function CompactAlert({ alert, onNavigate }) {
  const severity = (alert.severity || 'medium').toLowerCase()

  return (
    <div className="flex items-center gap-2 py-1 text-[11px]">
      <span className="px-1 py-0.5 rounded text-[9px] font-bold"
            style={{ background: SEVERITY_COLORS[severity], color: '#fff' }}>
        {severity.toUpperCase().slice(0, 4)}
      </span>
      <span style={{ color: 'var(--aegis-text)' }}>
        {alert.anomaly_type?.replace(/_/g, ' ')}
      </span>
      {alert.bssid && (
        <MacAddress mac={alert.bssid} compact clickable onNavigate={onNavigate} />
      )}
      <span className="ml-auto" style={{ color: 'var(--aegis-muted)' }}>
        {formatRelativeTime(alert.timestamp)}
      </span>
    </div>
  )
}
