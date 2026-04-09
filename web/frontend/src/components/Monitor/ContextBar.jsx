import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { useUIStore } from '../../stores/uiStore'
import { useState, useEffect } from 'react'
import { formatClock } from '../../utils/formatTime'
import { riskColor as getRiskColor } from '../shared/SeverityBadge'

export function ContextBar() {
  const alerts = useEventStore(s => s.alerts)
  const severityCounts = useEventStore(s => s.severityCounts)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const riskScores = useDeviceStore(s => s.riskScores)
  const toggleEventDrawer = useUIStore(s => s.toggleEventDrawer)
  const eventDrawerOpen = useUIStore(s => s.eventDrawerOpen)
  const openSettings = useUIStore(s => s.openSettings)
  const [clock, setClock] = useState('')

  const timePrefs = useUIStore(s => s.timePrefs)
  useEffect(() => {
    const tick = () => setClock(formatClock(new Date()))
    tick()
    const id = setInterval(tick, 1000)
    return () => clearInterval(id)
  }, [timePrefs])

  // Use backend severity_counts (full DB count) when available, fall back to filtering local array
  const critCount = severityCounts?.CRITICAL ?? alerts.filter(a => a.severity === 'CRITICAL').length
  const highCount = severityCounts?.HIGH ?? alerts.filter(a => a.severity === 'HIGH').length
  const deviceCount = wifiDevices.length + bleDevices.length

  // Aggregate risk
  const scores = Object.values(riskScores)
  const maxRisk = scores.length > 0 ? Math.max(...scores) : 0
  const riskLabel = maxRisk >= 8 ? 'CRITICAL' : maxRisk >= 5 ? 'ELEVATED' : maxRisk >= 2 ? 'LOW' : 'CLEAR'
  const riskClr = getRiskColor(maxRisk * 10)

  return (
    <div className="flex items-center justify-between px-4 py-1.5 text-[11px] shrink-0"
         style={{ background: 'var(--aegis-bg3)', borderTop: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
      <button
        onClick={toggleEventDrawer}
        className="flex items-center gap-2 px-2 py-0.5 rounded transition-colors"
        style={{
          background: (critCount + highCount) > 0 ? 'color-mix(in srgb, var(--aegis-danger) 15%, transparent)' : 'transparent',
          color: (critCount + highCount) > 0 ? 'var(--aegis-danger)' : 'var(--aegis-muted)',
          border: '1px solid transparent',
        }}
        title={eventDrawerOpen ? 'Close event log' : 'Open event log'}>
        {critCount > 0 && <span className="font-bold">{critCount} CRIT</span>}
        {highCount > 0 && <span className="font-semibold">{highCount} HIGH</span>}
        {critCount === 0 && highCount === 0 && <span>No alerts</span>}
        <span style={{ color: 'var(--aegis-muted)' }}>{eventDrawerOpen ? '▾' : '▴'}</span>
      </button>

      <div className="flex items-center gap-4">
        <span>{deviceCount} devices</span>
        <span style={{ color: riskClr, fontWeight: 600 }}>Risk: {riskLabel}</span>
        <button
          onClick={() => openSettings('display')}
          className="font-mono cursor-pointer rounded px-1 py-0.5 transition-colors"
          style={{ background: 'transparent', border: 'none', color: 'inherit' }}
          onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg)'}
          onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
          title="Click to change time settings"
        >{clock}</button>
      </div>
    </div>
  )
}
