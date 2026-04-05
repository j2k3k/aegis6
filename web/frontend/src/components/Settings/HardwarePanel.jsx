import { useState, useEffect, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { useUIStore } from '../../stores/uiStore'
import { useSystemStore } from '../../stores/systemStore'

export function HardwarePanel() {
  const setSetupWizardOpen = useUIStore(s => s.setSetupWizardOpen)
  const status = useSystemStore(s => s.status)
  const isPcapMode = status?.ingest_mode === 'pcap'
  const [wifiAdapters, setWifiAdapters] = useState([])
  const [bleIfaces, setBleIfaces] = useState([])
  const [gps, setGps] = useState(null)
  const [antennaProfiles, setAntennaProfiles] = useState([])
  const [activeAntenna, setActiveAntenna] = useState(null)
  const [actionMsg, setActionMsg] = useState('')
  const actionTimerRef = useRef(null)
  const [alertPcapEnabled, setAlertPcapEnabled] = useState(false)

  const showActionMessage = (text, duration = 3000) => {
    if (actionTimerRef.current) clearTimeout(actionTimerRef.current)
    setActionMsg(text)
    actionTimerRef.current = setTimeout(() => setActionMsg(''), duration)
  }

  const loadHardware = async () => {
    const [wifi, ble, gpsData, ant, act, gpsLive, pcapCfg] = await Promise.all([
      apiFetch('/api/hardware/wifi'),
      apiFetch('/api/hardware/ble'),
      apiFetch('/api/hardware/gps'),
      apiFetch('/api/antenna/profiles'),
      apiFetch('/api/antenna/active'),
      apiFetch('/api/gps/source'),
      apiFetch('/api/pcap/alert-capture'),
    ])
    if (wifi) setWifiAdapters(wifi)
    if (ble) setBleIfaces(ble)
    // Merge hardware detection with live GPS status (source, accuracy, configured_source)
    if (gpsData || gpsLive) setGps({ ...(gpsData || {}), ...(gpsLive || {}) })
    if (ant) setAntennaProfiles(ant)
    if (act) setActiveAntenna(act)
    if (pcapCfg) setAlertPcapEnabled(!!pcapCfg.enabled)
  }

  useEffect(() => {
    loadHardware()
    // Poll GPS status every 5s so mode/position stay fresh (GPS mode flaps 0↔3)
    const gpsInterval = setInterval(async () => {
      const [gpsData, gpsLive] = await Promise.all([
        apiFetch('/api/hardware/gps', {}, { retries: 0 }),
        apiFetch('/api/gps/source', {}, { retries: 0 }),
      ])
      if (gpsData || gpsLive) setGps(prev => ({ ...(prev || {}), ...(gpsData || {}), ...(gpsLive || {}) }))
    }, 5000)
    return () => {
      clearInterval(gpsInterval)
      if (actionTimerRef.current) clearTimeout(actionTimerRef.current)
    }
  }, [])

  const action = async (url, body = {}) => {
    const data = await apiFetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showActionMessage(`Error: ${data.error}`)
    } else if (data) {
      await loadHardware()
      showActionMessage(data.message || data.status || 'Done')
    } else {
      showActionMessage('Error: Failed to execute action')
    }
  }

  return (
    <div className="p-3 text-xs space-y-3">
      {actionMsg && (
        <div className="px-2 py-1 rounded text-[10px]"
             style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>{actionMsg}</div>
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
        <div className="space-y-2">
          {gps ? (
            <div className="space-y-0.5">
              <div>Status: <span className="font-medium" style={{ color:
                gps.mode >= 2 ? '#30d158' :
                gps.mode === 1 ? '#ff9f0a' :
                (gps.lat && gps.lon) ? '#ff9f0a' : '#ff453a'
              }}>{
                gps.mode >= 2 ? `${gps.mode}D Satellite Fix (${gps.satellites_used || '?'} sats)` :
                gps.mode === 1 ? `WiFi Geolocation (±${gps.accuracy?.toFixed(0) || '?'}m)` :
                (gps.lat && gps.lon) ? 'Position Available (mode unstable)' :
                'No Fix'
              }</span></div>
              {gps.lat ? <div>Position: {gps.lat?.toFixed(6)}, {gps.lon?.toFixed(6)}</div> : null}
              {gps.source === 'wifi' && <div style={{ color: '#ff9f0a', fontSize: '0.75rem' }}>WiFi position is approximate (~1-25km accuracy)</div>}
            </div>
          ) : <span style={{ color: 'var(--aegis-muted)' }}>GPS data unavailable</span>}
          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--aegis-muted)', marginBottom: '0.25rem' }}>Position Source</div>
            <div className="flex gap-1">
              {['both', 'gps', 'wifi'].map(src => (
                <button key={src} onClick={async () => {
                  await action('/api/gps/source', { source: src })
                }}
                  className="px-2 py-0.5 rounded text-xs"
                  style={{
                    background: (gps?.configured_source || 'both') === src ? 'var(--aegis-accent)' : 'var(--aegis-card)',
                    color: (gps?.configured_source || 'both') === src ? '#000' : 'var(--aegis-text)',
                    border: '1px solid var(--aegis-border)',
                  }}
                >
                  {src === 'both' ? 'GPS + WiFi Fallback' : src === 'gps' ? 'GPS Only' : 'WiFi Only'}
                </button>
              ))}
            </div>
          </div>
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

      {/* Alert PCAP Capture */}
      <Section title="Alert PCAP Capture">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <button onClick={async () => {
              const next = !alertPcapEnabled
              const data = await apiFetch('/api/pcap/alert-capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ enabled: next }),
              }, { retries: 1, confirm: true, allowHttpError: true })
              if (data && !data.error) {
                setAlertPcapEnabled(data.enabled)
                showActionMessage(data.enabled ? 'Alert PCAP capture enabled' : 'Alert PCAP capture disabled')
              }
            }}
              className="px-2 py-0.5 rounded border text-[10px] font-medium"
              style={{
                background: alertPcapEnabled ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                borderColor: alertPcapEnabled ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                color: alertPcapEnabled ? '#000' : 'var(--aegis-text)',
              }}>
              {alertPcapEnabled ? 'Enabled' : 'Disabled'}
            </button>
            <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              Save packet captures around HIGH/CRITICAL alerts
            </span>
          </div>
        </div>
      </Section>

      {/* Setup */}
      <Section title="Setup">
        <div className="space-y-1">
          {isPcapMode && (
            <div className="text-[10px] mb-1" style={{ color: 'var(--aegis-warning)' }}>
              Currently in PCAP Replay mode
            </div>
          )}
          <SmallBtn label="Re-run Setup Wizard" onClick={() => setSetupWizardOpen(true)} />
          <span className="ml-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
            Change mode, reconfigure hardware, or load a new PCAP
          </span>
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
