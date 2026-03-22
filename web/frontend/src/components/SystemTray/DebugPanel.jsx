import { useState, useEffect, useRef } from 'react'
import { useSystemStore } from '../../stores/systemStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'

const STATUS_COLORS = {
  running: 'var(--aegis-success)',
  monitor: 'var(--aegis-success)',
  available: 'var(--aegis-success)',
  connected: 'var(--aegis-success)',
  active: 'var(--aegis-success)',
  managed: 'var(--aegis-warning)',
  waiting: 'var(--aegis-warning)',
  degraded: 'var(--aegis-warning)',
  unknown: 'var(--aegis-muted)',
  not_configured: 'var(--aegis-muted)',
  missing: 'var(--aegis-danger)',
  blocked: 'var(--aegis-danger)',
  failed: 'var(--aegis-danger)',
  error: 'var(--aegis-danger)',
  stopped: 'var(--aegis-danger)',
}

function StatusDot({ status }) {
  const color = STATUS_COLORS[status] || 'var(--aegis-muted)'
  return (
    <span style={{
      width: '6px', height: '6px', borderRadius: '50%', display: 'inline-block',
      background: color, flexShrink: 0, marginTop: '3px',
    }} />
  )
}

function SensorCard({ title, data }) {
  if (!data) return null
  const status = data.service_status || data.status || 'unknown'
  const entries = Object.entries(data).filter(([k]) =>
    !['service_status', 'service_detail', 'error'].includes(k)
  )
  return (
    <div className="rounded p-1.5 mb-1" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
      <div className="flex items-center gap-1 mb-0.5">
        <StatusDot status={status} />
        <span className="font-medium" style={{ color: 'var(--aegis-text)', fontSize: '10px' }}>{title}</span>
        <span className="ml-auto" style={{ color: STATUS_COLORS[status] || 'var(--aegis-muted)', fontSize: '9px' }}>{status}</span>
      </div>
      {data.error && (
        <div className="text-[8px] mt-0.5 px-1 py-0.5 rounded" style={{ color: 'var(--aegis-danger)', background: 'rgba(255,0,0,0.05)' }}>
          {data.error}
        </div>
      )}
      {data.service_detail && (
        <div className="text-[8px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>{data.service_detail}</div>
      )}
      <div className="grid grid-cols-2 gap-x-3 gap-y-0 mt-0.5 text-[8px]" style={{ color: 'var(--aegis-muted)' }}>
        {entries.map(([k, v]) => (
          <div key={k} className="flex justify-between">
            <span>{k.replace(/_/g, ' ')}:</span>
            <span style={{ color: v === true ? 'var(--aegis-success)' : v === false ? 'var(--aegis-danger)' : 'var(--aegis-text)' }}>
              {typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v)}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

export function DebugPanel() {
  const [logs, setLogs] = useState([])
  const [diag, setDiag] = useState(null)
  const logRef = useRef(null)
  const connected = useSystemStore(s => s.connected)
  const services = useSystemStore(s => s.services)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const alerts = useEventStore(s => s.alerts)

  // Poll diagnostics endpoint
  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch('/api/system/diagnostics')
        if (res.ok) {
          const data = await res.json()
          setDiag(data)
          const ts = new Date().toLocaleTimeString()
          setLogs(prev => [...prev.slice(-80), {
            ts,
            msg: `WiFi: ${data.sensors?.wifi_2g5g?.status || '?'} | BLE: ${data.sensors?.ble?.status || '?'} | GPS: ${data.sensors?.gps?.mode_label || '?'} | WQ: ${data.subsystems?.database?.write_queue_size || 0}`,
          }])
        }
      } catch (err) {
        console.warn('[DebugPanel] diagnostics poll error: ' + err.message)
      }
    }
    poll()
    const interval = setInterval(poll, 5000)
    return () => clearInterval(interval)
  }, [])

  // Track SSE connection state
  useEffect(() => {
    const ts = new Date().toLocaleTimeString()
    setLogs(prev => [...prev.slice(-80), {
      ts,
      msg: `SSE: ${connected ? 'connected' : 'disconnected'}`,
      level: connected ? 'info' : 'warn',
    }])
  }, [connected])

  // Auto-scroll
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight
  }, [logs])

  const sensors = diag?.sensors || {}
  const subsystems = diag?.subsystems || {}

  return (
    <div className="p-3 text-xs flex flex-col h-full overflow-auto">
      <div className="text-sm font-semibold mb-2" style={{ color: 'var(--aegis-text)' }}>
        Debug Console
      </div>

      {/* Quick stats bar */}
      <div className="flex gap-3 mb-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        <span>WiFi: <b style={{ color: 'var(--aegis-text)' }}>{wifiDevices?.length || 0}</b></span>
        <span>BLE: <b style={{ color: 'var(--aegis-text)' }}>{bleDevices?.length || 0}</b></span>
        <span>Alerts: <b style={{ color: 'var(--aegis-text)' }}>{alerts?.length || 0}</b></span>
        <span>SSE: <b style={{ color: connected ? 'var(--aegis-success)' : 'var(--aegis-danger)' }}>{connected ? 'OK' : 'DOWN'}</b></span>
      </div>

      {/* Sensor cards */}
      <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Sensors:</div>
      <SensorCard title="WiFi 2.4/5 GHz" data={sensors.wifi_2g5g} />
      <SensorCard title="WiFi 6 GHz" data={sensors.wifi_6g} />
      <SensorCard title="BLE" data={sensors.ble} />
      <SensorCard title="GPS" data={sensors.gps} />

      {/* Subsystems */}
      <div className="text-[10px] font-medium mb-1 mt-1" style={{ color: 'var(--aegis-muted)' }}>Subsystems:</div>
      <div className="grid grid-cols-2 gap-x-4 gap-y-0.5 text-[9px] mb-2">
        {Object.entries(subsystems).map(([name, info]) => (
          <div key={name} className="flex items-center gap-1">
            <StatusDot status={info.active ? 'running' : 'stopped'} />
            <span style={{ color: 'var(--aegis-muted)' }}>{name.replace(/_/g, ' ')}</span>
            {info.write_queue_size !== undefined && (
              <span className="ml-auto" style={{ color: info.write_queue_size > 5000 ? 'var(--aegis-danger)' : 'var(--aegis-muted)' }}>
                q:{info.write_queue_size}
              </span>
            )}
            {info.identities !== undefined && (
              <span className="ml-auto" style={{ color: 'var(--aegis-muted)' }}>{info.identities}</span>
            )}
            {info.chains_detected !== undefined && (
              <span className="ml-auto" style={{ color: 'var(--aegis-muted)' }}>{info.chains_detected}</span>
            )}
          </div>
        ))}
      </div>

      {/* Service status from SSE */}
      {Object.keys(services || {}).length > 0 && (
        <>
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Services (live):</div>
          <div className="grid grid-cols-2 gap-x-4 gap-y-0.5 text-[9px] mb-2">
            {Object.entries(services).map(([name, info]) => (
              <div key={name} className="flex items-center gap-1">
                <StatusDot status={info.status || 'unknown'} />
                <span style={{ color: 'var(--aegis-muted)' }}>{name}</span>
              </div>
            ))}
          </div>
        </>
      )}

      {/* Log output */}
      <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Log:</div>
      <div ref={logRef} className="flex-1 overflow-auto rounded p-1.5 font-mono text-[9px] leading-relaxed"
           style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)', minHeight: '60px' }}>
        {logs.map((l, i) => (
          <div key={i} style={{ color: l.level === 'warn' ? 'var(--aegis-warning)' : l.level === 'error' ? 'var(--aegis-danger)' : 'var(--aegis-muted)' }}>
            <span style={{ opacity: 0.5 }}>{l.ts}</span> {l.msg}
          </div>
        ))}
        {logs.length === 0 && <div>Waiting for data...</div>}
      </div>

      {/* Actions */}
      <div className="flex gap-2 mt-2">
        <button onClick={() => setLogs([])} className="px-2 py-0.5 rounded text-[10px]"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          Clear Log
        </button>
        <button onClick={async () => {
          try {
            const res = await fetch('/api/system/diagnostics')
            const data = await res.json()
            setDiag(data)
            setLogs(prev => [...prev, { ts: new Date().toLocaleTimeString(), msg: 'Diagnostics refreshed' }])
          } catch (e) {
            setLogs(prev => [...prev, { ts: new Date().toLocaleTimeString(), msg: `Error: ${e.message}`, level: 'error' }])
          }
        }} className="px-2 py-0.5 rounded text-[10px]"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          Refresh Diag
        </button>
      </div>
    </div>
  )
}
