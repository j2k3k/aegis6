export const ROW_HEIGHT = 36 // px per row (accommodates vendor+MAC two-line display)

export function formatAge(sec) {
  if (sec == null) return '-'
  if (sec < 60) return `${Math.round(sec)}s`
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  if (sec < 86400) return `${Math.round(sec / 3600)}h`
  return `${Math.round(sec / 86400)}d`
}

// Re-export centralized risk color mapping
export { riskColor } from '../shared/SeverityBadge'

/**
 * Format a unix timestamp into a human-readable relative time.
 * Used by DeviceHistoryTable and any other component needing "3m ago" style.
 */
export { formatRelativeTime as formatTimestamp } from '../../utils/formatTime'

export function SignalBars({ dbm }) {
  const strength = dbm > -50 ? 4 : dbm > -60 ? 3 : dbm > -70 ? 2 : dbm > -80 ? 1 : 0
  // Color reflects signal quality: green=strong, yellow=fair, orange=weak, red=critical
  const color = strength >= 3 ? 'var(--aegis-success)'
    : strength === 2 ? 'var(--aegis-warning)'
    : strength === 1 ? 'var(--aegis-risk-high)'
    : 'var(--aegis-danger)'
  return (
    <span className="inline-flex items-end gap-px" title={`${dbm} dBm`}>
      {[1, 2, 3, 4].map(i => (
        <span key={i} style={{
          width: '3px',
          height: `${4 + i * 3}px`,
          background: i <= strength ? color : 'var(--aegis-border)',
          borderRadius: '2px',
        }} />
      ))}
    </span>
  )
}

/** SVG device class icon — 12x12 crisp inline icons */
export function DeviceClassIcon({ cls, color = 'currentColor', size = 12 }) {
  const props = { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: color, strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': 'true' }
  switch (cls) {
    case 'ap':
      // Radio tower / antenna
      return <svg {...props}><path d="M4.9 16.1C1 12.2 1 5.8 4.9 1.9"/><path d="M7.8 4.7a6.14 6.14 0 0 0-.8 7.5"/><circle cx="12" cy="9" r="2"/><path d="M16.2 4.7a6.14 6.14 0 0 1 .8 7.5"/><path d="M19.1 1.9a10.14 10.14 0 0 1 0 14.2"/><path d="M12 11v9"/><path d="M8 20h8"/></svg>
    case 'client':
      // Laptop
      return <svg {...props}><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><path d="M2 17h20M6 21h12"/></svg>
    case 'mobile':
      // Smartphone
      return <svg {...props}><rect x="5" y="2" width="14" height="20" rx="2" ry="2"/><path d="M12 18h.01"/></svg>
    case 'iot':
      // Chip / circuit
      return <svg {...props}><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3"/></svg>
    case 'infrastructure':
      // Server
      return <svg {...props}><rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><path d="M6 6h.01M6 18h.01"/></svg>
    case 'attack-tool':
      // Warning triangle
      return <svg {...props}><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/><path d="M12 9v4M12 17h.01"/></svg>
    default:
      // Question / unknown
      return <svg {...props}><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><path d="M12 17h.01"/></svg>
  }
}

/** Infer device class from device data when device_class is not set by backend. */
export function inferDeviceClass(d) {
  return d.device_class || (d.beacon_seen ? 'ap' : d.type === 'ble' ? 'mobile' : 'unknown')
}

/** Map device class to theme color variable. */
export function deviceClassColor(dc) {
  return dc === 'attack-tool' ? 'var(--aegis-danger)' : dc === 'iot' ? 'var(--aegis-warning)'
       : dc === 'ap' ? 'var(--aegis-cyan)' : dc === 'mobile' ? 'var(--aegis-success)'
       : dc === 'infrastructure' ? 'var(--aegis-accent)' : dc === 'client' ? 'var(--aegis-cyan)'
       : 'var(--aegis-muted)'
}

/** Short display label for a device class. */
export function deviceClassLabel(dc) {
  return dc === 'ap' ? 'AP' : dc === 'client' ? 'Client' : dc === 'mobile' ? 'Mobile'
       : dc === 'iot' ? 'IoT' : dc === 'infrastructure' ? 'Infra' : dc === 'attack-tool' ? 'Attack'
       : dc === 'unknown' ? '-' : dc
}

/** Shared device type column cell for Live and History tables. */
export function DeviceClassCell({ getValue }) {
  const dc = getValue()
  return <span className="text-[10px] font-medium" style={{ color: deviceClassColor(dc) }}>{deviceClassLabel(dc)}</span>
}

/** Risk trend arrow: compares current score to previous snapshot */
export function RiskTrend({ current, previous }) {
  if (previous == null || current === 0) return null
  const delta = current - previous
  if (Math.abs(delta) < 5) return null // ignore noise
  const rising = delta > 0
  return (
    <span className="text-[9px] font-bold ml-0.5"
          title={`${rising ? '+' : ''}${delta} from previous`}
          style={{
            color: rising ? 'var(--aegis-danger)' : 'var(--aegis-success)',
            animation: rising && delta >= 20 ? 'pulse 1s infinite' : 'none',
          }}>
      {rising ? '▲' : '▼'}
    </span>
  )
}
