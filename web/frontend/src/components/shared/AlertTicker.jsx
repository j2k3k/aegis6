import { useMemo } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { formatRelativeTime } from '../../utils/formatTime'

/**
 * Single-line alert ticker at the bottom of the screen.
 * Always visible regardless of mode. Shows the most recent critical/high alert.
 * Clicking enters Investigate mode for that alert's device.
 */
export function AlertTicker() {
  const alerts = useEventStore(s => s.alerts)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  // Memoize the filter to avoid creating a new array on every render.
  // Only recomputes when the alerts array reference changes.
  const latest = useMemo(() => {
    for (let i = alerts.length - 1; i >= 0; i--) {
      const a = alerts[i]
      if (a.severity === 'CRITICAL' || a.severity === 'HIGH') return a
    }
    return null
  }, [alerts])

  if (!latest) return <div className="alert-ticker empty" />

  const key = `${latest.timestamp}::${latest.bssid}::${latest.anomaly_type}`

  return (
    <div
      className={`alert-ticker ${latest.severity.toLowerCase()}`}
      onClick={() => enterInvestigate('alert', key)}
      role="status"
    >
      <span className="ticker-severity">{latest.severity}</span>
      <span className="ticker-type">{latest.anomaly_type?.replace(/_/g, ' ')}</span>
      <span className="ticker-detail">{latest.details || latest.bssid}</span>
      <span className="ticker-time">{formatRelativeTime(latest.timestamp)}</span>
    </div>
  )
}
