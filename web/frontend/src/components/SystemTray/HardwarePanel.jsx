import { useState, useEffect } from 'react'

export function HardwarePanel() {
  const [hw, setHw] = useState(null)
  const [wifiAdapters, setWifiAdapters] = useState([])
  const [bleIfaces, setBleIfaces] = useState([])
  const [gps, setGps] = useState(null)
  const [antennaProfiles, setAntennaProfiles] = useState([])
  const [activeAntenna, setActiveAntenna] = useState(null)
  const [actionMsg, setActionMsg] = useState('')

  useEffect(() => {
    const load = async () => {
      try {
        const [hwRes, wifiRes, bleRes, gpsRes, antRes, actRes] = await Promise.all([
          fetch('/api/hardware/status'),
          fetch('/api/hardware/wifi'),
          fetch('/api/hardware/ble'),
          fetch('/api/hardware/gps'),
          fetch('/api/antenna/profiles'),
          fetch('/api/antenna/active'),
        ])
        setHw(await hwRes.json())
        setWifiAdapters(await wifiRes.json())
        setBleIfaces(await bleRes.json())
        setGps(await gpsRes.json())
        setAntennaProfiles(await antRes.json())
        setActiveAntenna(await actRes.json())
      } catch (err) {
        console.warn('[HardwarePanel] load hardware status failed:', err.message)
      }
    }
    load()
  }, [])

  const action = async (url, body = {}) => {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      const data = await res.json()
      setActionMsg(data.message || data.status || 'Done')
      setTimeout(() => setActionMsg(''), 3000)
    } catch (e) {
      setActionMsg('Error: ' + e.message)
    }
  }

  return (
    <div className="p-3 text-xs space-y-3">
      {actionMsg && (
        <div className="px-2 py-1 rounded text-[10px]"
             style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{actionMsg}</div>
      )}

      {/* WiFi */}
      <Section title="WiFi Monitor">
        <div className="space-y-1">
          {wifiAdapters.length > 0 ? wifiAdapters.map((a, i) => (
            <div key={i} className="flex items-center justify-between">
              <span className="font-mono">{a.interface || a.name || a}</span>
              <span style={{ color: 'var(--aegis-muted)' }}>{a.mode || ''}</span>
            </div>
          )) : <span style={{ color: 'var(--aegis-muted)' }}>No adapters detected</span>}
          <div className="flex gap-2 mt-1">
            <SmallBtn label="Start Monitor" onClick={() => action('/api/system/monitor/start')} />
            <SmallBtn label="Stop Monitor" onClick={() => action('/api/system/monitor/stop')} />
          </div>
        </div>
      </Section>

      {/* BLE */}
      <Section title="BLE Scanner">
        <div className="space-y-1">
          {bleIfaces.length > 0 ? bleIfaces.map((b, i) => (
            <div key={i} className="font-mono">{b.interface || b.name || b}</div>
          )) : <span style={{ color: 'var(--aegis-muted)' }}>No BLE interfaces</span>}
          <div className="flex gap-2 mt-1">
            <SmallBtn label="Start BLE" onClick={() => action('/api/system/ble/start')} />
            <SmallBtn label="Stop BLE" onClick={() => action('/api/system/ble/stop')} />
          </div>
        </div>
      </Section>

      {/* GPS */}
      <Section title="GPS">
        <div>
          {gps ? (
            <div className="space-y-0.5">
              <div>Mode: <span className="font-medium">{gps.mode >= 2 ? `${gps.mode}D Fix` : 'No Fix'}</span></div>
              {gps.lat && <div>Lat: {gps.lat?.toFixed(6)}, Lon: {gps.lon?.toFixed(6)}</div>}
            </div>
          ) : <span style={{ color: 'var(--aegis-muted)' }}>GPS data unavailable</span>}
        </div>
      </Section>

      {/* Antenna */}
      <Section title="Antenna Profile">
        <div className="space-y-1">
          {activeAntenna && <div>Active: <span className="font-medium">{activeAntenna.profile || activeAntenna.name || 'Default'}</span></div>}
          <div className="flex flex-wrap gap-1">
            {(Array.isArray(antennaProfiles) ? antennaProfiles : []).map((p, i) => (
              <SmallBtn key={i} label={p.name || p.id || p}
                        onClick={() => action('/api/antenna/set', { profile: p.id || p.name || p })} />
            ))}
          </div>
        </div>
      </Section>
    </div>
  )
}

function Section({ title, children }) {
  return (
    <div>
      <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>{title}</div>
      {children}
    </div>
  )
}

function SmallBtn({ label, onClick }) {
  return (
    <button onClick={onClick}
            className="px-2 py-0.5 rounded border text-[10px] font-medium"
            style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
      {label}
    </button>
  )
}
