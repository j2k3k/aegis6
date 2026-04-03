import { useMemo } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'

const FILTERS = [
  { key: null, label: 'All' },
  { key: 'high_risk', label: 'High Risk' },
  { key: 'wifi6', label: 'WiFi 6' },
  { key: 'unauth', label: 'Unauthorized' },
  { key: 'hidden', label: 'Hidden SSID' },
  { key: 'new', label: 'New <5m' },
  { key: 'ble_rpa', label: 'BLE RPA' },
  { key: 'muted', label: 'Muted' },
]

export function QuickFilters() {
  const activeFilters = useDeviceStore(s => s.activeFilters)
  const toggleFilter = useDeviceStore(s => s.toggleFilter)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const riskScores = useDeviceStore(s => s.riskScores)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)

  const counts = useMemo(() => {
    const riskMap = {}
    riskScores.forEach(r => { riskMap[r.bssid?.toUpperCase()] = r })

    const c = { high_risk: 0, wifi6: 0, unauth: 0, hidden: 0, new: 0, ble_rpa: 0, muted: 0 }
    for (const d of wifiDevices) {
      const bssidUp = d.bssid?.toUpperCase()
      const risk = riskMap[bssidUp]?.score ?? 0
      if (risk >= 40) c.high_risk++
      if (d.he_capable) c.wifi6++
      if (!authorizedBssids.has(bssidUp) && !authorizedBssids.has(d.bssid)) c.unauth++
      if (!d.ssid || d.ssid === '<hidden>') c.hidden++
      if ((d.age_sec ?? Infinity) <= 300) c.new++
      if (d.is_rpa) c.ble_rpa++
      const ssid = d.ssid || ''
      if (mutedSsids.has(ssid)) c.muted++
    }
    return c
  }, [wifiDevices, riskScores, authorizedBssids, mutedSsids])

  const handleClick = (key) => {
    if (key === null) {
      activeFilters.forEach(f => toggleFilter(f))
    } else {
      toggleFilter(key)
    }
  }

  const totalDevices = wifiDevices.length

  return (
    <div className="flex items-center gap-1 px-3 py-1.5 overflow-x-auto border-b shrink-0"
         style={{ borderColor: 'var(--aegis-border)' }}>
      {FILTERS.map(f => {
        const isActive = f.key === null ? activeFilters.size === 0 : activeFilters.has(f.key)
        const count = f.key === null ? totalDevices : counts[f.key] || 0
        return (
          <button key={f.key || 'all'}
                  onClick={() => handleClick(f.key)}
                  className="px-2 py-0.5 text-[11px] rounded border whitespace-nowrap font-medium"
                  style={{
                    background: isActive ? 'var(--aegis-accent-bg)' : 'var(--aegis-bg)',
                    borderColor: isActive ? 'var(--aegis-accent-bg)' : 'var(--aegis-border)',
                    color: isActive ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  }}
                  aria-pressed={isActive}>
            {f.label}
            {count > 0 && (
              <span className="ml-1 px-1 rounded-full text-[9px] tabular-nums"
                    style={{
                      background: isActive ? 'rgba(255,255,255,0.25)' : 'var(--aegis-bg3)',
                      color: isActive ? 'var(--aegis-on-color)'
                           : f.key === 'high_risk' ? 'var(--aegis-danger)'
                           : 'var(--aegis-muted)',
                    }}>
                {count}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}
