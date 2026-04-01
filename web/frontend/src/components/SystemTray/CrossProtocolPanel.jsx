import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'

function useVendorLookup() {
  const devices = useDeviceStore(s => s.wifiDevices)
  const history = useDeviceStore(s => s.historyDevices)
  return (mac) => {
    if (!mac) return null
    const upper = mac.toUpperCase()
    const lower = mac.toLowerCase()
    const d = devices.find(d => d.bssid === upper || d.bssid === lower)
      || history.find(d => d.bssid === upper || d.bssid === lower)
    const v = d?.vendor
    return v && v !== 'Unknown' ? v : null
  }
}

const CONF_COLORS = {
  high: 'var(--aegis-danger)',
  medium: 'var(--aegis-warning)',
  low: 'var(--aegis-muted)',
}

function confLevel(c) {
  if (c >= 0.7) return 'high'
  if (c >= 0.4) return 'medium'
  return 'low'
}

function LinkRow({ link, lookupVendor }) {
  const level = confLevel(link.confidence ?? 0)
  const wifiVendor = lookupVendor(link.wifi_mac)
  return (
    <div className="flex items-center gap-2 px-3 py-1.5 border-b"
         style={{ borderColor: 'var(--aegis-border)' }}>
      {/* WiFi side */}
      <div className="flex-1 min-w-0">
        <div className="text-[11px] font-mono truncate" style={{ color: 'var(--aegis-text)' }}>
          {link.wifi_mac || '—'}
        </div>
        <div className="text-[10px] truncate" style={{ color: 'var(--aegis-muted)' }}>
          {wifiVendor || link.wifi_ssid || 'WiFi'}
        </div>
      </div>

      {/* Link indicator */}
      <div className="flex flex-col items-center px-2">
        <div className="text-[10px] font-medium" style={{ color: CONF_COLORS[level] }}>
          {Math.round((link.confidence ?? 0) * 100)}%
        </div>
        <div style={{
          width: 32, height: 2, borderRadius: 1,
          background: CONF_COLORS[level],
        }} />
        <div className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>
          {link.evidence_count ?? 0} ev
        </div>
      </div>

      {/* BLE side */}
      <div className="flex-1 min-w-0 text-right">
        <div className="text-[11px] font-mono truncate" style={{ color: 'var(--aegis-accent)' }}>
          {link.ble_mac || '—'}
        </div>
        <div className="text-[10px] truncate" style={{ color: 'var(--aegis-muted)' }}>
          {link.ble_vendor || 'BLE'}
        </div>
      </div>
    </div>
  )
}

export function CrossProtocolPanel() {
  const data = useEventStore(s => s.crossProtocol)
  const links = data?.links ?? []
  const stats = data?.stats ?? {}
  const lookupVendor = useVendorLookup()

  return (
    <div className="flex flex-col h-full">
      {/* Stats header */}
      <div className="flex items-center gap-4 px-3 py-2 border-b"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg3)' }}>
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>
          CROSS-PROTOCOL WiFi×BLE
        </span>
        <div className="flex gap-3 ml-auto text-[10px]">
          <span style={{ color: 'var(--aegis-text)' }}>
            Links: <b>{stats.total_links ?? links.length}</b>
          </span>
          <span style={{ color: 'var(--aegis-text)' }}>
            WiFi: <b>{stats.wifi_macs ?? 0}</b>
          </span>
          <span style={{ color: 'var(--aegis-accent)' }}>
            BLE: <b>{stats.ble_macs ?? 0}</b>
          </span>
        </div>
      </div>

      {/* Column headers */}
      <div className="flex items-center gap-2 px-3 py-1 text-[10px] font-medium"
           style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg)' }}>
        <div className="flex-1">WiFi MAC / SSID</div>
        <div className="w-16 text-center">Conf</div>
        <div className="flex-1 text-right">BLE MAC / Vendor</div>
      </div>

      {/* Link list */}
      <div className="flex-1 overflow-auto">
        {links.length === 0 ? (
          <div className="flex items-center justify-center h-full text-[11px]"
               style={{ color: 'var(--aegis-muted)' }}>
            No cross-protocol links detected yet
          </div>
        ) : (
          links.map((link, i) => <LinkRow key={link.wifi_mac + link.ble_mac + i} link={link} lookupVendor={lookupVendor} />)
        )}
      </div>
    </div>
  )
}
