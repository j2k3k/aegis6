import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { filterChainsByMac, filterAlertsByMac } from '../../utils/investigateFilters'
import { SEVERITY_COLORS, TEMPLATE_LABELS } from '../../utils/threatConstants'
import { formatAbsoluteTime } from '../../utils/formatTime'
import { DeauthStats } from '../DevicePanel/DetailWidgets'
import { MacAddress } from '../shared/MacAddress'

/**
 * Deep-dive threat tab: full chain visualization, complete alert timeline, deauth stats.
 */
export function ThreatDetailPane({ target, onNavigate }) {
  const attackChains = useEventStore(s => s.attackChains)
  const alerts = useEventStore(s => s.alerts)
  const detail = useDeviceStore(s => s.selectedDetail)

  const mac = target.id
  const chains = filterChainsByMac(attackChains, mac)
  const entityAlerts = filterAlertsByMac(alerts, mac)
  const deauth = detail?.deauth_stats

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

      {/* Deauth deep stats */}
      {deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0 || deauth.rate_15m > 0) && (
        <div className="card">
          <h3 className="card-title">Deauth Activity</h3>
          <DeauthStats stats={deauth} />
        </div>
      )}

      {chains.length === 0 && entityAlerts.length === 0 && (!deauth || deauth.rate_1m === 0) && (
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
        <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
              style={{ background: SEVERITY_COLORS[severity], color: '#fff' }}>
          {severity.toUpperCase()}
        </span>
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
      <span className="px-1 py-0.5 rounded text-[9px] font-bold"
            style={{ background: SEVERITY_COLORS[severity], color: '#fff' }}>
        {severity.toUpperCase()}
      </span>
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
