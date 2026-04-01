import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'

const SEVERITY_COLORS = {
  critical: 'var(--aegis-danger)',
  high: '#f97316',
  medium: 'var(--aegis-warning)',
  low: 'var(--aegis-muted)',
}

const TEMPLATE_LABELS = {
  EVIL_TWIN_SETUP: 'Evil Twin',
  PMKID_SWEEP: 'PMKID Sweep',
  CRYPTO_DOWNGRADE: 'Crypto Downgrade',
  KROOK_EXPLOIT: 'Kr00k Exploit',
  KARMA_DEPLOY: 'KARMA Deploy',
}

function StepDot({ step, total, index }) {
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

function useVendorLookup() {
  const devices = useDeviceStore(s => s.wifiDevices)
  const history = useDeviceStore(s => s.historyDevices)
  return (mac) => {
    if (!mac) return null
    const upper = mac.toUpperCase()
    const lower = mac.toLowerCase()
    const d = devices.find(d => d.bssid === upper || d.bssid === lower)
      || history.find(d => d.bssid === upper || d.bssid === lower)
    const v = d?.vendor
    return v && v !== 'Unknown' ? v : null
  }
}

function ChainCard({ chain, lookupVendor }) {
  const templateLabel = TEMPLATE_LABELS[chain.template] || chain.template || 'Unknown'
  const severity = chain.severity || 'medium'
  const progress = chain.steps_matched != null && chain.steps_total
    ? Math.round((chain.steps_matched / chain.steps_total) * 100)
    : 0
  const steps = chain.steps || []
  const mac = chain.target_bssid || chain.bssid || ''
  const vendor = lookupVendor(mac)

  return (
    <div className="border-b px-3 py-2" style={{ borderColor: 'var(--aegis-border)' }}>
      {/* Header */}
      <div className="flex items-center gap-2 mb-1">
        <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
              style={{
                background: SEVERITY_COLORS[severity],
                color: '#fff',
              }}>
          {severity.toUpperCase()}
        </span>
        <span className="text-[11px] font-medium" style={{ color: 'var(--aegis-text)' }}>
          {templateLabel}
        </span>
        <div className="ml-auto text-right">
          <div className="text-[10px] font-mono" style={{ color: 'var(--aegis-muted)' }}>{mac}</div>
          {vendor && <div className="text-[9px]" style={{ color: 'var(--aegis-text)' }}>{vendor}</div>}
        </div>
      </div>

      {/* Progress bar */}
      <div className="flex items-center gap-2 mb-1">
        <div style={{
          flex: 1, height: 3, borderRadius: 2,
          background: 'var(--aegis-border)',
        }}>
          <div style={{
            width: `${progress}%`, height: '100%', borderRadius: 2,
            background: SEVERITY_COLORS[severity],
            transition: 'width 0.3s',
          }} />
        </div>
        <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
          {chain.steps_matched ?? 0}/{chain.steps_total ?? 0}
        </span>
      </div>

      {/* Step dots */}
      {steps.length > 0 && (
        <div className="flex items-start gap-1 overflow-x-auto py-1">
          {steps.map((step, i) => (
            <StepDot key={i} step={step} total={steps.length} index={i} />
          ))}
        </div>
      )}

      {/* Timestamp */}
      <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
        Started: {chain.first_seen ? new Date(chain.first_seen * 1000).toLocaleTimeString() : '—'}
        {chain.last_event && (
          <> · Last: {new Date(chain.last_event * 1000).toLocaleTimeString()}</>
        )}
      </div>
    </div>
  )
}

export function AttackChainPanel() {
  const data = useEventStore(s => s.attackChains)
  const chains = data?.chains ?? []
  const stats = data?.stats ?? {}
  const lookupVendor = useVendorLookup()

  return (
    <div className="flex flex-col h-full">
      {/* Stats header */}
      <div className="flex items-center gap-4 px-3 py-2 border-b"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg3)' }}>
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>
          ATTACK CHAIN DETECTION
        </span>
        <div className="flex gap-3 ml-auto text-[10px]">
          <span style={{ color: 'var(--aegis-danger)' }}>
            Active: <b>{stats.active_chains ?? chains.length}</b>
          </span>
          <span style={{ color: 'var(--aegis-warning)' }}>
            Events: <b>{stats.total_events ?? 0}</b>
          </span>
          <span style={{ color: 'var(--aegis-text)' }}>
            Templates: <b>{stats.templates_loaded ?? 5}</b>
          </span>
        </div>
      </div>

      {/* Chain list */}
      <div className="flex-1 overflow-auto">
        {chains.length === 0 ? (
          <div className="flex items-center justify-center h-full text-[11px]"
               style={{ color: 'var(--aegis-muted)' }}>
            No active attack chains detected
          </div>
        ) : (
          chains.map((chain, i) => (
            <ChainCard key={chain.chain_id || chain.template + i} chain={chain} lookupVendor={lookupVendor} />
          ))
        )}
      </div>
    </div>
  )
}
