import { useEffect, useRef, useState } from 'react'
import { useEventStore } from '../stores/eventStore'
import { useDeviceStore } from '../stores/deviceStore'

export function AlertToast() {
  const alerts = useEventStore(s => s.alerts)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const [toasts, setToasts] = useState([])
  const prevCount = useRef(alerts.length)
  const timeoutIdsRef = useRef([])

  useEffect(() => {
    return () => {
      timeoutIdsRef.current.forEach(clearTimeout)
      timeoutIdsRef.current = []
    }
  }, [])

  useEffect(() => {
    if (alerts.length <= prevCount.current) {
      prevCount.current = alerts.length
      return
    }

    // New alerts arrived
    const newAlerts = alerts.slice(0, alerts.length - prevCount.current)
    prevCount.current = alerts.length

    const critical = newAlerts.filter(a => a.severity === 'CRITICAL' || a.severity === 'HIGH')
    if (critical.length === 0) return

    const newToasts = critical.slice(0, 3).map((a, i) => ({
      id: Date.now() + i,
      anomaly_type: a.anomaly_type,
      bssid: a.bssid,
      severity: a.severity,
    }))

    setToasts(prev => [...newToasts, ...prev].slice(0, 3))

    // Auto-dismiss after 5s
    newToasts.forEach(t => {
      const timeoutId = setTimeout(() => {
        timeoutIdsRef.current = timeoutIdsRef.current.filter(id => id !== timeoutId)
        setToasts(prev => prev.filter(p => p.id !== t.id))
      }, 5000)
      timeoutIdsRef.current.push(timeoutId)
    })
  }, [alerts])

  const handleClick = (toast) => {
    if (toast.bssid) {
      selectDevice(toast.bssid)
      setSelectedMacFilter(toast.bssid)
    }
    setToasts(prev => prev.filter(t => t.id !== toast.id))
  }

  if (toasts.length === 0) return null

  return (
    <div className="fixed top-12 right-4 z-[9999] flex flex-col gap-2" style={{ pointerEvents: 'auto' }} role="alert" aria-live="polite">
      {toasts.map(t => (
        <div key={t.id}
             onClick={() => handleClick(t)}
             className="flex items-center gap-2 px-3 py-2 rounded shadow-lg cursor-pointer text-xs font-medium"
             style={{
               background: t.severity === 'CRITICAL' ? 'var(--aegis-risk-critical)'
                 : t.severity === 'HIGH' ? 'var(--aegis-risk-high)'
                 : 'var(--aegis-risk-med-high)',
               color: '#fff',
               minWidth: '240px',
               animation: 'slideIn 0.2s ease-out',
               boxShadow: t.severity === 'CRITICAL' ? '0 0 12px var(--aegis-danger)' : '0 4px 12px rgba(0,0,0,0.4)',
             }}>
          <span className="font-bold">{t.anomaly_type}</span>
          <span className="opacity-80 font-mono text-[10px]">{t.bssid?.slice(-8)}</span>
          <span className="ml-auto px-1.5 py-0.5 rounded text-[9px]"
                style={{ background: 'var(--aegis-bg)' }}>
            {t.severity}
          </span>
        </div>
      ))}
    </div>
  )
}
