import { useMemo } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { inferDeviceClass } from './DeviceTableUtils'

const FILTERS = [
  { key: null, label: 'All' },
  { key: 'high_risk', label: 'High Risk' },
  { key: 'wifi6', label: 'WiFi 6' },
  { key: 'unauth', label: 'Unauthorized' },
  { key: 'hidden', label: 'Hidden SSID' },
  { key: 'new', label: 'New <5m' },
  { key: 'ble_rpa', label: 'BLE RPA' },
  { key: 'muted', label: 'Muted' },
  // Device type filters
  { key: 'type_ap', label: 'APs', separator: true },
  { key: 'type_client', label: 'Clients' },
  { key: 'type_mobile', label: 'Mobile' },
  { key: 'type_iot', label: 'IoT' },
]

const VIS_CLASSES = [
  { key: 'ap', label: 'APs' },
  { key: 'client', label: 'Clients' },
  { key: 'mobile', label: 'Mobile' },
  { key: 'iot', label: 'IoT' },
  { key: 'infrastructure', label: 'Infra' },
  { key: 'attack-tool', label: 'Attack' },
  { key: 'unknown', label: 'Unk' },
]

const VIS_ICONS = { show: '\u25CF', dim: '\u25D2', hide: '\u25CB' } // filled, half, empty circle
const VIS_COLORS = {
  show: 'var(--aegis-success)',
  dim: 'var(--aegis-warning)',
  hide: 'var(--aegis-muted)',
}

export function QuickFilters({ mode = 'live' }) {
  const isHistory = mode === 'history'
  const activeFilters = useDeviceStore(s => isHistory ? s.activeHistoryFilters : s.activeFilters)
  const toggleFilter = useDeviceStore(s => isHistory ? s.toggleHistoryFilter : s.toggleFilter)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const deviceHistory = useDeviceStore(s => s.deviceHistory)
  const riskScores = useDeviceStore(s => s.riskScores)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const classVisibility = useDeviceStore(s => s.classVisibility)
  const cycleClassVisibility = useDeviceStore(s => s.cycleClassVisibility)

  const counts = useMemo(() => {
    const riskMap = {}
    riskScores.forEach(r => { riskMap[r.bssid?.toUpperCase()] = r })

    const source = isHistory ? Object.values(deviceHistory) : wifiDevices

    const c = {
      high_risk: 0, wifi6: 0, unauth: 0, hidden: 0, new: 0, ble_rpa: 0, muted: 0,
      type_ap: 0, type_client: 0, type_mobile: 0, type_iot: 0,
    }
    for (const d of source) {
      const bssidUp = (d.bssid || d.mac || '').toUpperCase()
      const risk = riskMap[bssidUp]?.score ?? d.risk ?? 0
      if (risk >= 40) c.high_risk++
      if (d.he_capable) c.wifi6++
      if (!authorizedBssids.has(bssidUp) && !d.authorized) c.unauth++
      if (!d.ssid || d.ssid === '<hidden>') c.hidden++
      if ((d.age_sec ?? Infinity) <= 300) c.new++
      if (d.is_rpa) c.ble_rpa++
      const ssid = d.ssid || ''
      if (mutedSsids.has(ssid)) c.muted++
      const dc = inferDeviceClass(d)
      if (dc === 'ap') c.type_ap++
      else if (dc === 'client') c.type_client++
      else if (dc === 'mobile') c.type_mobile++
      else if (dc === 'iot') c.type_iot++
    }
    return c
  }, [isHistory, wifiDevices, deviceHistory, riskScores, authorizedBssids, mutedSsids])

  const handleClick = (key) => {
    if (key === null) {
      activeFilters.forEach(f => toggleFilter(f))
    } else {
      toggleFilter(key)
    }
  }

  const totalDevices = isHistory ? Object.keys(deviceHistory).length : wifiDevices.length

  return (
    <div className="flex items-center gap-1 px-3 py-1.5 overflow-x-auto border-b shrink-0"
         style={{ borderColor: 'var(--aegis-border)' }}>
      {FILTERS.map(f => {
        const isActive = f.key === null ? activeFilters.size === 0 : activeFilters.has(f.key)
        const count = f.key === null ? totalDevices : counts[f.key] || 0
        return (
          <span key={f.key || 'all'} className="contents">
            {f.separator && (
              <span className="w-px h-4 mx-0.5 shrink-0" style={{ background: 'var(--aegis-border)' }} />
            )}
            <button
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
                        background: isActive ? 'var(--aegis-bg3)' : 'var(--aegis-bg3)',
                        color: isActive ? 'var(--aegis-on-color)'
                             : f.key === 'high_risk' ? 'var(--aegis-danger)'
                             : 'var(--aegis-muted)',
                      }}>
                  {count}
                </span>
              )}
            </button>
          </span>
        )
      })}

      {/* Visibility controls — HIDE/DIM/SHOW per device class */}
      <span className="w-px h-4 mx-1 shrink-0" style={{ background: 'var(--aegis-border)' }} />
      <span className="text-[9px] font-semibold shrink-0" style={{ color: 'var(--aegis-muted)' }}>VIS</span>
      {VIS_CLASSES.map(vc => {
        const vis = classVisibility[vc.key] || 'show'
        return (
          <button
            key={`vis_${vc.key}`}
            onClick={() => cycleClassVisibility(vc.key)}
            className="px-1.5 py-0.5 text-[10px] rounded border whitespace-nowrap font-medium"
            title={`${vc.label}: ${vis.toUpperCase()} (click to cycle)`}
            style={{
              background: vis === 'hide' ? 'color-mix(in srgb, var(--aegis-danger) 10%, var(--aegis-bg))' :
                         vis === 'dim' ? 'color-mix(in srgb, var(--aegis-warning) 10%, var(--aegis-bg))' :
                         'var(--aegis-bg)',
              borderColor: vis === 'hide' ? 'color-mix(in srgb, var(--aegis-danger) 30%, var(--aegis-border))' :
                          vis === 'dim' ? 'color-mix(in srgb, var(--aegis-warning) 30%, var(--aegis-border))' :
                          'var(--aegis-border)',
              color: VIS_COLORS[vis],
            }}
          >
            <span style={{ marginRight: 2 }}>{VIS_ICONS[vis]}</span>
            {vc.label}
          </button>
        )
      })}
    </div>
  )
}
