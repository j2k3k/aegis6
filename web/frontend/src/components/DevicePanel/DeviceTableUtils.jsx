export const ROW_HEIGHT = 36 // px per row (accommodates vendor+MAC two-line display)

export function formatAge(sec) {
  if (sec == null) return '-'
  if (sec < 60) return `${Math.round(sec)}s`
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  if (sec < 86400) return `${Math.round(sec / 3600)}h`
  return `${Math.round(sec / 86400)}d`
}

export function riskColor(score) {
  if (score >= 90) return 'var(--aegis-risk-critical)'
  if (score >= 70) return 'var(--aegis-risk-high)'
  if (score >= 50) return 'var(--aegis-risk-med-high)'
  if (score >= 30) return 'var(--aegis-risk-med)'
  if (score >= 15) return 'var(--aegis-risk-med-low)'
  return 'var(--aegis-risk-low)'
}

/**
 * Format a unix timestamp into a human-readable relative time.
 * Used by DeviceHistoryTable and any other component needing "3m ago" style.
 */
export function formatTimestamp(ts) {
  if (!ts) return '-'
  const d = new Date(ts * 1000)
  const now = new Date()
  const diffMs = now - d
  const diffMin = Math.round(diffMs / 60000)
  if (diffMin < 1) return 'just now'
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHr = Math.round(diffMin / 60)
  if (diffHr < 24) return `${diffHr}h ago`
  const diffDay = Math.round(diffHr / 24)
  if (diffDay < 7) return `${diffDay}d ago`
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

export function SignalBars({ dbm }) {
  const strength = dbm > -50 ? 4 : dbm > -60 ? 3 : dbm > -70 ? 2 : dbm > -80 ? 1 : 0
  return (
    <span className="inline-flex items-end gap-px" title={`${dbm} dBm`}>
      {[1, 2, 3, 4].map(i => (
        <span key={i} style={{
          width: '3px',
          height: `${4 + i * 3}px`,
          background: i <= strength ? 'var(--aegis-success)' : 'var(--aegis-border)',
          borderRadius: '1px',
        }} />
      ))}
    </span>
  )
}
