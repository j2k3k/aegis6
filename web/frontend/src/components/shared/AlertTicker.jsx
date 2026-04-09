import { useMemo, useState, useEffect } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { firstMac, formatDatetime } from '../../utils/formatTime'

/**
 * Single-line alert ticker at the bottom of the screen.
 * Shows the most recent critical/high alert with a relative "ago" time.
 * Auto-hides after 60 seconds, dismissable with X.
 * Clicking the alert enters Investigate mode for that device.
 */
export function AlertTicker() {
  const alerts = useEventStore(s => s.alerts)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)
  const [dismissed, setDismissed] = useState(null) // timestamp of dismissed alert

  const latest = useMemo(() => {
    for (let i = alerts.length - 1; i >= 0; i--) {
      const a = alerts[i]
      if (a.severity === 'CRITICAL' || a.severity === 'HIGH') return a
    }
    return null
  }, [alerts])

  // Reset dismissed state when a new alert comes in
  const latestKey = latest ? `${latest.timestamp}::${latest.bssid}` : null
  useEffect(() => {
    setDismissed(null)
  }, [latestKey])

  // Relative "ago" that ticks every 10s
  const [, setTick] = useState(0)
  useEffect(() => {
    const id = setInterval(() => setTick(t => t + 1), 10000)
    return () => clearInterval(id)
  }, [])

  if (!latest || dismissed === latestKey) return <div className="alert-ticker empty" />

  const agoText = formatAgo(latest.timestamp)

  return (
    <div className={`alert-ticker ${latest.severity.toLowerCase()}`} role="status">
      <div
        className="flex-1 flex items-center gap-2 cursor-pointer min-w-0"
        onClick={() => enterInvestigate('device', firstMac(latest.bssid))}
        title="Click to investigate this device"
      >
        <span className="ticker-severity">{latest.severity}</span>
        <span className="ticker-type">{latest.anomaly_type?.replace(/_/g, ' ')}</span>
        <span className="ticker-detail truncate">{latest.details || latest.bssid}</span>
        <span className="ticker-time shrink-0">{formatDatetime(latest.timestamp)} ({agoText})</span>
      </div>
      <button
        onClick={(e) => { e.stopPropagation(); setDismissed(latestKey) }}
        className="shrink-0 ml-2 px-1 opacity-50 hover:opacity-100"
        style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', fontSize: '12px' }}
        title="Dismiss"
        aria-label="Dismiss alert ticker"
      >✕</button>
    </div>
  )
}

/** Always-relative time: "12s ago", "3m ago", "2h ago", "1d ago" */
function formatAgo(ts) {
  if (!ts) return ''
  const d = typeof ts === 'number' ? (ts > 1e12 ? new Date(ts) : new Date(ts * 1000)) : new Date(ts)
  if (isNaN(d.getTime())) return ''
  const sec = Math.round((Date.now() - d.getTime()) / 1000)
  if (sec < 0) return 'just now'
  if (sec < 60) return `${sec}s ago`
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`
  if (sec < 86400) return `${Math.round(sec / 3600)}h ago`
  return `${Math.round(sec / 86400)}d ago`
}
