import { useDeviceStore } from '../../stores/deviceStore'

const FILTERS = [
  { key: null, label: 'All' },
  { key: 'high_risk', label: 'High Risk', countKey: true },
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

  // Count high risk devices
  const riskMap = {}
  riskScores.forEach(r => { riskMap[r.bssid?.toUpperCase()] = r })
  const highRiskCount = wifiDevices.filter(d => (riskMap[d.bssid?.toUpperCase()]?.score ?? 0) >= 40).length

  const handleClick = (key) => {
    if (key === null) {
      // "All" clears all filters
      activeFilters.forEach(f => toggleFilter(f))
    } else {
      toggleFilter(key)
    }
  }

  return (
    <div className="flex items-center gap-1 px-3 py-1.5 overflow-x-auto border-b shrink-0"
         style={{ borderColor: 'var(--aegis-border)' }}>
      {FILTERS.map(f => {
        const isActive = f.key === null ? activeFilters.size === 0 : activeFilters.has(f.key)
        return (
          <button key={f.key || 'all'}
                  onClick={() => handleClick(f.key)}
                  className="px-2 py-0.5 text-[11px] rounded border whitespace-nowrap font-medium"
                  style={{
                    background: isActive ? 'var(--aegis-accent-bg)' : 'var(--aegis-bg)',
                    borderColor: isActive ? 'var(--aegis-accent-bg)' : 'var(--aegis-border)',
                    color: isActive ? '#fff' : 'var(--aegis-muted)',
                  }}
                  aria-pressed={isActive}>
            {f.label}
            {f.countKey && highRiskCount > 0 && (
              <span className="ml-1 px-1 rounded-full text-[9px]"
                    style={{ background: 'var(--aegis-danger)', color: '#fff' }}>
                {highRiskCount}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}
