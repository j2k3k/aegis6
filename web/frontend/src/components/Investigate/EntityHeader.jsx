import { useMacLabel } from '../../hooks/useMacLabel'
import { useDeviceStore } from '../../stores/deviceStore'
import { riskColor } from '../shared/SeverityBadge'

/**
 * Entity header: MAC, vendor, risk badge.
 * Shows at the top of InvestigateView below breadcrumbs.
 */
export function EntityHeader({ target, onBack }) {
  const resolve = useMacLabel()
  const detail = useDeviceStore(s => s.selectedDetail)
  const info = resolve(target.id)
  // Fall back to selectedDetail for vendor/ssid when deviceHistory is empty
  const vendor = info.vendor || (detail?.vendor && detail.vendor !== 'Unknown' ? detail.vendor : null)
  const name = info.name || detail?.custom_name || null
  const ssid = info.ssid || (detail?.ssid && detail.ssid !== '<hidden>' ? detail.ssid : null)
  const subtitle = [name, ssid, vendor].filter(Boolean).join(' / ')
  const risk = detail?.risk?.score ?? detail?.risk ?? 0

  return (
    <div className="flex items-center gap-3 px-4 py-3 border-b"
         style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
      <button
        onClick={onBack}
        className="flex items-center gap-1 px-2 py-1 rounded text-xs"
        style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}
      >
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M19 12H5M12 19l-7-7 7-7" />
        </svg>
        Back
      </button>

      <div className="flex-1 flex items-baseline gap-3">
        <span className="font-mono text-sm font-bold" style={{ color: 'var(--aegis-text)' }}>
          {info.mac}
        </span>
        {subtitle && (
          <span className="text-xs" style={{ color: 'var(--aegis-muted)' }}>
            {subtitle}
          </span>
        )}
      </div>

      {risk > 0 && (
        <div className="flex items-center gap-2">
          <span className="text-xs font-medium" style={{ color: 'var(--aegis-muted)' }}>RISK</span>
          <RiskBadge score={risk} />
        </div>
      )}
    </div>
  )
}

function RiskBadge({ score }) {
  return (
    <span className="px-2 py-0.5 rounded text-xs font-bold"
          style={{ background: riskColor(score), color: 'var(--aegis-on-color)' }}>
      {score}
    </span>
  )
}
