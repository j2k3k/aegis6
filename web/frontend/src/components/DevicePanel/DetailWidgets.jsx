/**
 * Reusable sub-components for DeviceDetail panel.
 * Extracted from DeviceDetail.jsx for clarity and testability.
 */

const BANDIT_META = {
  pwnagotchi: { label: 'PWNAGOTCHI', color: 'var(--aegis-purple)' },
  wifi_pineapple: { label: 'PINEAPPLE', color: 'var(--aegis-risk-med-high)' },
  flipper_zero: { label: 'FLIPPER', color: 'var(--aegis-cyan)' },
}

export function BanditBadge({ type, confidence }) {
  const meta = BANDIT_META[type] || { label: type?.toUpperCase(), color: 'var(--aegis-danger)' }
  return (
    <span className="px-1.5 py-0.5 rounded text-[9px] font-bold inline-flex items-center gap-1"
          style={{ background: meta.color, color: 'var(--aegis-on-color)' }}>
      <span>{meta.label}</span>
      {confidence < 0.8 && (
        <span style={{ opacity: 0.7 }}>{Math.round(confidence * 100)}%</span>
      )}
    </span>
  )
}

export function DeauthStats({ stats }) {
  const maxRate = Math.max(stats.rate_1m || 0, stats.rate_5m || 0, stats.rate_15m || 0, 1)
  return (
    <div className="mb-3 p-2 rounded" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
      <div className="flex items-center gap-2 mb-1.5">
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-danger)' }}>
          Deauth Activity
        </span>
        {stats.is_targeted && (
          <span className="text-[9px] px-1 py-0.5 rounded"
                style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>TARGETED</span>
        )}
        {stats.is_broadcast && (
          <span className="text-[9px] px-1 py-0.5 rounded"
                style={{ background: 'var(--aegis-warning)', color: 'var(--aegis-on-color)' }}>BROADCAST</span>
        )}
      </div>
      <div className="space-y-1">
        {[
          { label: '1m', value: stats.rate_1m ?? 0 },
          { label: '5m', value: stats.rate_5m ?? 0 },
          { label: '15m', value: stats.rate_15m ?? 0 },
        ].map(r => (
          <div key={r.label} className="flex items-center gap-2">
            <span className="text-[9px] w-6 text-right" style={{ color: 'var(--aegis-muted)' }}>{r.label}</span>
            <div style={{ flex: 1, height: 4, borderRadius: 4, background: 'var(--aegis-border)' }}>
              <div style={{
                width: `${Math.min(100, (r.value / maxRate) * 100)}%`,
                height: '100%', borderRadius: 4,
                background: r.value > 10 ? 'var(--aegis-danger)' : 'var(--aegis-warning)',
                transition: 'width 0.3s',
              }} />
            </div>
            <span className="text-[9px] w-8 font-mono" style={{ color: 'var(--aegis-text)' }}>{r.value}</span>
          </div>
        ))}
      </div>
      {stats.unique_targets > 0 && (
        <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
          {stats.unique_targets} unique target{stats.unique_targets > 1 ? 's' : ''}
        </div>
      )}
    </div>
  )
}

export function CrossProtocolLinks({ data }) {
  const links = data.linked_macs || data.ble_macs || []
  if (links.length === 0 && !data.confidence) return null
  return (
    <div className="mb-3 p-2 rounded" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)40' }}>
      <div className="flex items-center gap-2 mb-1">
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-accent)' }}>
          Cross-Protocol Links
        </span>
        {data.confidence != null && (
          <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>
            {Math.round(data.confidence * 100)}% confidence
          </span>
        )}
      </div>
      {links.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {links.map((mac, i) => (
            <span key={i} className="font-mono px-1.5 py-0.5 rounded text-[9px]"
                  style={{ background: 'var(--aegis-accent)15', color: 'var(--aegis-accent)', border: '1px solid var(--aegis-accent)30' }}>
              {mac}
            </span>
          ))}
        </div>
      )}
      {data.evidence_count > 0 && (
        <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
          {data.evidence_count} evidence point{data.evidence_count > 1 ? 's' : ''}
        </div>
      )}
    </div>
  )
}

export function RiskBreakdown({ score, level, reasons }) {
  const scoreColor = score >= 70 ? 'var(--aegis-danger)' : score >= 40 ? 'var(--aegis-warning)' : 'var(--aegis-success)'
  return (
    <div className="mb-2">
      <div className="flex items-center gap-2 mb-1">
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>Risk Factors</span>
        <div className="flex items-center gap-1 ml-auto">
          <div style={{ width: 50, height: 4, borderRadius: 4, background: 'var(--aegis-border)' }}>
            <div style={{
              width: `${Math.min(100, score)}%`, height: '100%', borderRadius: 4,
              background: scoreColor,
            }} />
          </div>
          <span className="text-[9px] font-bold" style={{ color: scoreColor }}>
            {score} {level ? `(${level})` : ''}
          </span>
        </div>
      </div>
      <div className="flex flex-wrap gap-1">
        {reasons.map((r, i) => (
          <span key={i} className="px-1.5 py-0.5 rounded text-[10px]"
                style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)', opacity: 0.8 }}>
            {r}
          </span>
        ))}
      </div>
    </div>
  )
}

export function Indicator({ label, value, color }) {
  return (
    <div className="flex flex-col items-center p-1.5 rounded"
         style={{ background: 'var(--aegis-bg)' }}>
      <span className="text-sm font-bold" style={{ color }}>{value}</span>
      <span className="text-[9px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>{label}</span>
    </div>
  )
}

export function ActionButton({ label, onClick, active, activeColor }) {
  return (
    <button onClick={onClick}
            className="px-2 py-0.5 rounded border text-[10px] font-medium transition-colors"
            style={{
              background: active ? activeColor : 'var(--aegis-bg)',
              borderColor: active ? activeColor : 'var(--aegis-border)',
              color: active ? 'var(--aegis-on-color)' : 'var(--aegis-text)',
            }}>
      {label}
    </button>
  )
}
