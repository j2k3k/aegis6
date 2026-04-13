import { useState, useEffect, useRef } from 'react'
import { useSystemStore } from '../../stores/systemStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { apiFetch } from '../../hooks/useApi'
import { formatClock } from '../../utils/formatTime'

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
      width: '8px', height: '8px', borderRadius: '50%', display: 'inline-block',
      verticalAlign: 'middle', background: color, flexShrink: 0,
      opacity: status === 'running' || status === 'active' || status === 'connected'
        ? 1 : 0.5,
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
    <div className="rounded-lg p-3 mb-2"
         style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
      <div className="flex items-center gap-2 mb-2">
        <StatusDot status={status} />
        <span className="font-semibold text-xs" style={{ color: 'var(--aegis-text)' }}>{title}</span>
        <span className="ml-auto text-[10px] font-medium px-1.5 py-0.5 rounded"
              style={{ color: STATUS_COLORS[status] || 'var(--aegis-muted)',
                       background: `color-mix(in srgb, ${STATUS_COLORS[status] || 'var(--aegis-muted)'} 15%, transparent)` }}>
          {status.replace(/_/g, ' ')}
        </span>
      </div>
      {data.error && (
        <div className="text-[11px] mb-2 px-2 py-1.5 rounded"
             style={{ color: 'var(--aegis-danger)', background: 'color-mix(in srgb, var(--aegis-danger) 10%, transparent)', border: '1px solid color-mix(in srgb, var(--aegis-danger) 20%, transparent)' }}>
          {data.error}
        </div>
      )}
      {data.service_detail && (
        <div className="text-[11px] mb-1" style={{ color: 'var(--aegis-muted)' }}>{data.service_detail}</div>
      )}
      <div className="grid grid-cols-2 gap-x-6 gap-y-1 text-[11px]">
        {entries.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-2">
            <span style={{ color: 'var(--aegis-muted)' }}>{k.replace(/_/g, ' ')}</span>
            <span className="font-mono font-medium"
                  style={{ color: v === true ? 'var(--aegis-success)' : v === false ? 'var(--aegis-danger)' : 'var(--aegis-text)' }}>
              {typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v)}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

function ServiceGrid({ services }) {
  if (!services || Object.keys(services).length === 0) return null
  const sorted = Object.entries(services).sort(([a], [b]) => a.localeCompare(b))
  return (
    <div className="grid grid-cols-3 gap-x-4 gap-y-1.5 text-[11px]">
      {sorted.map(([name, info]) => (
        <div key={name} className="flex items-center gap-2">
          <StatusDot status={info.status || 'unknown'} />
          <span style={{ color: 'var(--aegis-text)' }}>{name}</span>
        </div>
      ))}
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
      const data = await apiFetch('/api/system/diagnostics')
      if (data) {
        setDiag(data)
        const ts = formatClock(new Date())
        setLogs(prev => [...prev.slice(-80), {
          ts,
          msg: `WiFi: ${data.sensors?.wifi_2g5g?.status || '?'} | BLE: ${data.sensors?.ble?.status || '?'} | GPS: ${data.sensors?.gps?.mode_label || '?'} | WQ: ${data.subsystems?.database?.write_queue_size || 0}`,
        }])
      }
    }
    poll()
    const interval = setInterval(poll, 5000)
    return () => clearInterval(interval)
  }, [])

  // Track SSE connection state
  useEffect(() => {
    const ts = formatClock(new Date())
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
    <div className="p-4 flex flex-col h-full overflow-auto" style={{ gap: '16px' }}>
      {/* Header + stats */}
      <div>
        <h2 className="text-base font-bold mb-3" style={{ color: 'var(--aegis-text)' }}>
          Debug Console
        </h2>
        <div className="flex gap-6 text-xs font-medium" style={{ color: 'var(--aegis-muted)' }}>
          <span>WiFi: <b className="font-mono" style={{ color: 'var(--aegis-text)' }}>{wifiDevices?.length || 0}</b></span>
          <span>BLE: <b className="font-mono" style={{ color: 'var(--aegis-text)' }}>{bleDevices?.length || 0}</b></span>
          <span>Alerts: <b className="font-mono" style={{ color: 'var(--aegis-text)' }}>{alerts?.length || 0}</b></span>
          <span>SSE: <b style={{ color: connected ? 'var(--aegis-success)' : 'var(--aegis-danger)' }}>{connected ? 'OK' : 'DOWN'}</b></span>
        </div>
      </div>

      {/* Sensors */}
      <div>
        <h3 className="text-xs font-semibold uppercase tracking-wider mb-2"
            style={{ color: 'var(--aegis-muted)', letterSpacing: '0.08em' }}>Sensors</h3>
        <div className="grid grid-cols-2 gap-2">
          <SensorCard title="WiFi 2.4/5 GHz" data={sensors.wifi_2g5g} />
          <SensorCard title="WiFi 6 GHz" data={sensors.wifi_6g} />
          <SensorCard title="BLE" data={sensors.ble} />
          <SensorCard title="GPS" data={sensors.gps} />
        </div>
      </div>

      {/* Subsystems */}
      {Object.keys(subsystems).length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider mb-2"
              style={{ color: 'var(--aegis-muted)', letterSpacing: '0.08em' }}>Subsystems</h3>
          <div className="grid grid-cols-3 gap-x-6 gap-y-1.5 text-[11px]">
            {Object.entries(subsystems).map(([name, info]) => {
              // pcap inactive is normal (idle), not an error
              const subStatus = info.active ? 'running'
                : name === 'pcap' ? 'not_configured' : 'stopped'
              return (
              <div key={name} className="flex items-center gap-2">
                <StatusDot status={subStatus} />
                <span style={{ color: 'var(--aegis-text)' }}>{name.replace(/_/g, ' ')}</span>
                {name === 'pcap' && !info.active && (
                  <span className="text-[9px] px-1 py-0.5 rounded" style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg2)' }}>
                    not recording
                  </span>
                )}
                {name === 'pcap' && info.active && info.file && (
                  <span className="ml-auto font-mono text-[10px] truncate max-w-[120px]" style={{ color: 'var(--aegis-muted)' }} title={info.file}>
                    {info.file.split('/').pop()}
                  </span>
                )}
                {info.write_queue_size !== undefined && (
                  <span className="ml-auto font-mono text-[10px]"
                        style={{ color: info.write_queue_size > 5000 ? 'var(--aegis-danger)' : 'var(--aegis-muted)' }}>
                    q:{info.write_queue_size}
                  </span>
                )}
                {info.identities !== undefined && (
                  <span className="ml-auto font-mono text-[10px]" style={{ color: 'var(--aegis-muted)' }}>{info.identities}</span>
                )}
                {info.chains_detected !== undefined && (
                  <span className="ml-auto font-mono text-[10px]" style={{ color: 'var(--aegis-muted)' }}>{info.chains_detected}</span>
                )}
              </div>
            )})}
          </div>
        </div>
      )}

      {/* Services */}
      {Object.keys(services || {}).length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider mb-2"
              style={{ color: 'var(--aegis-muted)', letterSpacing: '0.08em' }}>Services (live)</h3>
          <ServiceGrid services={services} />
        </div>
      )}

      {/* Log */}
      <div className="flex-1 flex flex-col min-h-0">
        <div className="flex items-center justify-between mb-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider"
              style={{ color: 'var(--aegis-muted)', letterSpacing: '0.08em' }}>Log</h3>
          <div className="flex gap-2">
            <button onClick={() => setLogs([])} className="px-2 py-1 rounded text-[11px] font-medium"
                    style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
              Clear
            </button>
            <button onClick={async () => {
              const data = await apiFetch('/api/system/diagnostics')
              if (data) {
                setDiag(data)
                setLogs(prev => [...prev, { ts: formatClock(new Date()), msg: 'Diagnostics refreshed' }])
              } else {
                setLogs(prev => [...prev, { ts: formatClock(new Date()), msg: 'Failed to refresh diagnostics', level: 'error' }])
              }
            }} className="px-2 py-1 rounded text-[11px] font-medium"
                    style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
              Refresh
            </button>
          </div>
        </div>
        <div ref={logRef} className="flex-1 overflow-auto rounded-lg p-3 font-mono text-[11px] leading-[1.8]"
             style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', minHeight: '100px' }}>
          {logs.map((l, i) => (
            <div key={i} style={{ color: l.level === 'warn' ? 'var(--aegis-warning)' : l.level === 'error' ? 'var(--aegis-danger)' : 'var(--aegis-muted)' }}>
              <span style={{ color: 'var(--aegis-accent)', opacity: 0.7 }}>{l.ts}</span>
              {'  '}
              <span style={{ color: l.level === 'warn' ? 'var(--aegis-warning)' : l.level === 'error' ? 'var(--aegis-danger)' : 'var(--aegis-text)' }}>
                {l.msg}
              </span>
            </div>
          ))}
          {logs.length === 0 && <div style={{ color: 'var(--aegis-muted)' }}>Waiting for data...</div>}
        </div>
      </div>
    </div>
  )
}
