import { useState, useEffect, useRef } from 'react'
import { useSystemStore } from '../../stores/systemStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'

export function DebugPanel() {
  const [logs, setLogs] = useState([])
  const [sseStatus, setSseStatus] = useState('unknown')
  const logRef = useRef(null)
  const connected = useSystemStore(s => s.connected)
  const status = useSystemStore(s => s.status)
  const services = useSystemStore(s => s.services)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const alerts = useEventStore(s => s.alerts)

  // Poll backend debug info
  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch('/api/system/status')
        if (res.ok) {
          const data = await res.json()
          const ts = new Date().toLocaleTimeString()
          setLogs(prev => [...prev.slice(-100), {
            ts,
            msg: `Status: ${data.wifi_devices || 0} WiFi, ${data.ble_devices || 0} BLE, ${data.alerts || 0} alerts, uptime ${data.uptime_sec || 0}s`,
          }])
        }
      } catch {}
    }
    poll()
    const interval = setInterval(poll, 5000)
    return () => clearInterval(interval)
  }, [])

  // Track SSE connection state
  useEffect(() => {
    setSseStatus(connected ? 'connected' : 'disconnected')
    const ts = new Date().toLocaleTimeString()
    setLogs(prev => [...prev.slice(-100), {
      ts,
      msg: `SSE: ${connected ? 'connected' : 'disconnected'}`,
      level: connected ? 'info' : 'warn',
    }])
  }, [connected])

  // Auto-scroll
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight
  }, [logs])

  const serviceList = Object.entries(services || {})
  const storeStats = {
    'WiFi devices in store': wifiDevices?.length || 0,
    'BLE devices in store': bleDevices?.length || 0,
    'Alerts in store': alerts?.length || 0,
    'SSE connection': sseStatus,
  }

  return (
    <div className="p-3 text-xs flex flex-col h-full">
      <div className="text-sm font-semibold mb-2" style={{ color: 'var(--aegis-text)' }}>
        Debug Console
      </div>

      {/* Store stats */}
      <div className="grid grid-cols-2 gap-x-4 gap-y-1 mb-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        {Object.entries(storeStats).map(([k, v]) => (
          <div key={k} className="flex justify-between">
            <span>{k}:</span>
            <span style={{ color: typeof v === 'number' && v > 0 ? 'var(--aegis-success)' : v === 'connected' ? 'var(--aegis-success)' : 'var(--aegis-warning)' }}>{v}</span>
          </div>
        ))}
      </div>

      {/* Service status */}
      <div className="mb-2">
        <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Services:</div>
        <div className="grid grid-cols-2 gap-x-4 gap-y-0.5 text-[10px]">
          {serviceList.map(([name, info]) => (
            <div key={name} className="flex items-center gap-1">
              <span style={{
                width: '6px', height: '6px', borderRadius: '50%', display: 'inline-block',
                background: info.status === 'running' ? 'var(--aegis-success)' : info.status === 'degraded' ? 'var(--aegis-warning)' : 'var(--aegis-danger)',
              }} />
              <span style={{ color: 'var(--aegis-muted)' }}>{name}</span>
            </div>
          ))}
        </div>
      </div>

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
            const res = await fetch('/api/system/status')
            const data = await res.json()
            setLogs(prev => [...prev, { ts: new Date().toLocaleTimeString(), msg: JSON.stringify(data, null, 0).slice(0, 200) }])
          } catch (e) {
            setLogs(prev => [...prev, { ts: new Date().toLocaleTimeString(), msg: `Error: ${e.message}`, level: 'error' }])
          }
        }} className="px-2 py-0.5 rounded text-[10px]"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          Fetch Status
        </button>
      </div>
    </div>
  )
}
