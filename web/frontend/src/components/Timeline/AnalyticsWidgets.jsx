import { TIMEFRAMES, tooltipStyle } from './AnalyticsConstants'

export function SectionHeader({ title, subtitle }) {
  return (
    <div className="flex items-baseline gap-2 mb-1.5">
      <span className="text-[11px] font-semibold" style={{ color: 'var(--aegis-text)' }}>{title}</span>
      {subtitle && <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>{subtitle}</span>}
    </div>
  )
}

export function TimeframeSelector({ value, onChange }) {
  return (
    <div className="flex gap-0.5">
      {TIMEFRAMES.map(tf => (
        <button key={tf.label}
                onClick={() => onChange(tf.seconds)}
                className="px-1.5 py-0.5 text-[9px] rounded font-medium"
                style={{
                  background: value === tf.seconds ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                  color: value === tf.seconds ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: '1px solid var(--aegis-border)',
                }}>
          {tf.label}
        </button>
      ))}
    </div>
  )
}

export function CustomRiskTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="px-2 py-1 rounded text-[10px]" style={tooltipStyle}>
      <div className="font-bold" style={{ color: payload[0].fill }}>{d.range}</div>
      <div>{d.count} device{d.count !== 1 ? 's' : ''}</div>
      {d.devices?.length > 0 && (
        <div className="mt-0.5 pt-0.5" style={{ borderTop: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          {d.devices.slice(0, 5).map((dev, i) => (
            <div key={i}>{dev.vendor || dev.bssid} ({dev.score})</div>
          ))}
          {d.devices.length > 5 && <div>+{d.devices.length - 5} more</div>}
        </div>
      )}
    </div>
  )
}

export function CustomSignalTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="px-2 py-1 rounded text-[10px]" style={tooltipStyle}>
      <div className="font-bold">{d.time}</div>
      {d.signal != null && <div style={{ color: 'var(--aegis-accent)' }}>Signal: {d.signal} dBm</div>}
      {d.jitter != null && <div style={{ color: 'var(--aegis-warning)' }}>Jitter: {d.jitter} ms</div>}
    </div>
  )
}
