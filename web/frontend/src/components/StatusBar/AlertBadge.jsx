import { useEffect, useMemo, useState, useRef, useCallback } from 'react'
import { useUIStore } from '../../stores/uiStore'
import { useMacLabel } from '../../hooks/useMacLabel'
import { firstMac, formatRelativeTime } from '../../utils/formatTime'
import { severityColor } from '../shared/SeverityBadge'

/** Alert badge with dropdown panel showing individual alerts */
export function AlertBadge({ alerts, reviewedAlerts, unreviewedCount, markAllReviewed }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)
  const resolve = useMacLabel()

  // Close on outside click
  useEffect(() => {
    if (!open) return
    const handler = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false) }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [open])

  // Close on Escape
  useEffect(() => {
    if (!open) return
    const handler = (e) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('keydown', handler)
    return () => document.removeEventListener('keydown', handler)
  }, [open])

  const unreviewed = useMemo(() => {
    return alerts.filter(a => {
      const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
      return !reviewedAlerts.has(key)
    }).slice(0, 20) // Show max 20
  }, [alerts, reviewedAlerts])

  const handleAlertClick = useCallback((alert) => {
    if (alert.bssid) {
      enterInvestigate('device', firstMac(alert.bssid))
    }
    setOpen(false)
  }, [enterInvestigate])

  const formatTime = formatRelativeTime

  return (
    <div className="relative shrink-0" ref={ref}>
      <button
        className="alert-badge-expand"
        onClick={() => setOpen(!open)}
        title={`${unreviewedCount} unreviewed alert${unreviewedCount !== 1 ? 's' : ''}`}
      >
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
          <path d="M13.73 21a2 2 0 0 1-3.46 0" />
        </svg>
        <span className="alert-badge-expand__count">Alerts {unreviewedCount > 99 ? '99+' : unreviewedCount}</span>
      </button>

      {open && (
        <div
          className="absolute top-full left-0 mt-1 rounded-lg border overflow-hidden"
          style={{
            background: 'var(--aegis-bg2)',
            borderColor: 'var(--aegis-border)',
            width: 340,
            zIndex: 60,
          }}
        >
          {/* Header */}
          <div
            className="flex items-center justify-between px-3 py-1.5 border-b text-[11px]"
            style={{ borderColor: 'var(--aegis-border)' }}
          >
            <span className="font-bold" style={{ color: 'var(--aegis-text)' }}>
              Alerts ({unreviewedCount})
            </span>
            <button
              onClick={() => { markAllReviewed(); setOpen(false) }}
              className="px-2 py-0.5 rounded text-[10px] font-medium"
              style={{ color: 'var(--aegis-accent)', background: 'transparent' }}
            >
              Mark all read
            </button>
          </div>

          {/* Alert list */}
          <div className="overflow-y-auto" style={{ maxHeight: 300 }}>
            {unreviewed.length === 0 ? (
              <div className="px-3 py-4 text-center text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
                No unreviewed alerts
              </div>
            ) : (
              unreviewed.map((alert, i) => {
                const sev = alert.severity || (alert.anomaly_type?.includes('ROGUE') ? 'HIGH' : 'MEDIUM')
                return (
                  <button
                    key={i}
                    className="w-full text-left px-3 py-1.5 border-b flex items-start gap-2 text-[11px]"
                    style={{
                      borderColor: 'var(--aegis-border)',
                      background: 'transparent',
                      cursor: 'pointer',
                    }}
                    onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
                    onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
                    onClick={() => handleAlertClick(alert)}
                  >
                    <span
                      className="shrink-0 mt-0.5 rounded px-1 py-0 text-[9px] font-bold uppercase"
                      style={{
                        background: severityColor(sev),
                        color: 'var(--aegis-on-color)',
                      }}
                    >
                      {sev}
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className="font-medium truncate" style={{ color: 'var(--aegis-text)' }}>
                        {(alert.anomaly_type || 'ALERT').replace(/_/g, ' ')}
                      </div>
                      <div className="truncate" style={{ color: 'var(--aegis-muted)', fontSize: 10 }}>
                        {(() => {
                          const info = resolve(alert.bssid)
                          return info.vendor
                            ? `${info.short} · ${info.vendor}`
                            : (info.short || 'Unknown')
                        })()}
                        {alert.timestamp ? ` · ${formatTime(alert.timestamp)}` : ''}
                      </div>
                    </div>
                  </button>
                )
              })
            )}
          </div>
        </div>
      )}
    </div>
  )
}
