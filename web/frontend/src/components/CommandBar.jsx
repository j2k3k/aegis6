import { useState, useRef, useCallback, useEffect } from 'react'
import { useSystemStore } from '../stores/systemStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'

export function CommandBar() {
  const connected = useSystemStore(s => s.connected)
  const status = useSystemStore(s => s.status)
  const theme = useSystemStore(s => s.theme)
  const setTheme = useSystemStore(s => s.setTheme)
  const operator = useSystemStore(s => s.operator)
  const setOperator = useSystemStore(s => s.setOperator)
  const toggleSystemTray = useSystemStore(s => s.toggleSystemTray)
  const systemTrayOpen = useSystemStore(s => s.systemTrayOpen)
  const setSearchQuery = useDeviceStore(s => s.setSearchQuery)
  const searchQuery = useDeviceStore(s => s.searchQuery)
  const deviceCollapsed = useDeviceStore(s => s.panelCollapsed)
  const setDeviceCollapsed = useDeviceStore(s => s.setPanelCollapsed)
  const timelineCollapsed = useEventStore(s => s.panelCollapsed)
  const setTimelineCollapsed = useEventStore(s => s.setPanelCollapsed)

  const [pcapRecording, setPcapRecording] = useState(false)
  const [editingOperator, setEditingOperator] = useState(false)
  const [operatorInput, setOperatorInput] = useState(operator)
  const [searchResults, setSearchResults] = useState([])
  const [showResults, setShowResults] = useState(false)
  const debounceRef = useRef(null)

  const handleSearch = useCallback((value) => {
    setSearchQuery(value)
    if (debounceRef.current) clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(() => {
      if (!value.trim()) {
        setSearchResults([])
        setShowResults(false)
        return
      }
      const q = value.toLowerCase()
      const devices = useDeviceStore.getState().wifiDevices
      const alerts = useEventStore.getState().alerts
      const notes = useEventStore.getState().notes
      const results = []

      // Search devices
      devices.forEach(d => {
        if (d.bssid?.toLowerCase().includes(q) || d.ssid?.toLowerCase().includes(q) || d.vendor?.toLowerCase().includes(q)) {
          results.push({ type: 'device', label: `${d.ssid || d.bssid}`, sub: d.vendor || d.bssid, bssid: d.bssid })
        }
      })

      // Search alerts
      alerts.forEach(a => {
        if (a.bssid?.toLowerCase().includes(q) || a.anomaly_type?.toLowerCase().includes(q)) {
          results.push({ type: 'alert', label: a.anomaly_type, sub: a.bssid, bssid: a.bssid })
        }
      })

      // Search notes
      notes.forEach(n => {
        if (n.note?.toLowerCase().includes(q)) {
          results.push({ type: 'note', label: n.note?.substring(0, 60), sub: n.operator })
        }
      })

      setSearchResults(results.slice(0, 15))
      setShowResults(results.length > 0)
    }, 200)
  }, [setSearchQuery])

  const handleResultClick = (result) => {
    if (result.bssid) {
      useDeviceStore.getState().selectDevice(result.bssid)
      useEventStore.getState().setSelectedMacFilter(result.bssid)
    }
    setShowResults(false)
  }

  const togglePcap = async () => {
    try {
      if (pcapRecording) {
        await fetch('/api/pcap/stop', { method: 'POST' })
        setPcapRecording(false)
      } else {
        await fetch('/api/pcap/start', { method: 'POST' })
        setPcapRecording(true)
      }
    } catch {}
  }

  const saveOperator = () => {
    setOperator(operatorInput)
    setEditingOperator(false)
  }

  // Close search results on click outside
  useEffect(() => {
    const handler = () => setShowResults(false)
    document.addEventListener('click', handler)
    return () => document.removeEventListener('click', handler)
  }, [])

  const monitorActive = status?.monitor_active ?? false
  const bleActive = status?.ble_active ?? false
  const gpsFix = status?.gps_fix ?? false
  const currentChannel = status?.current_channel ?? '-'

  return (
    <div className="flex items-center gap-2 px-3 py-1.5 border-b"
         style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
      {/* Branding */}
      <div className="flex items-center gap-2 mr-3 shrink-0">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent)"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M4.9 16.1C1 12.2 1 5.8 4.9 1.9"/>
          <path d="M7.8 4.7a6.14 6.14 0 0 0-.8 7.5"/>
          <circle cx="12" cy="9" r="2"/>
          <path d="M16.2 4.7a6.14 6.14 0 0 1 .8 7.5"/>
          <path d="M19.1 1.9a10.14 10.14 0 0 1 0 14.2"/>
          <path d="M12 11v9"/><path d="M8 20h8"/>
        </svg>
        <span className="font-bold text-sm tracking-wide" style={{ color: 'var(--aegis-accent)' }}>
          AEGIS-6 <span style={{ color: 'var(--aegis-text)', opacity: 0.7 }}>KERNELCON</span>
        </span>
      </div>

      {/* Status pills */}
      <div className="flex items-center gap-1.5 mr-2">
        <StatusPill label="MON" active={monitorActive} />
        <StatusPill label="BLE" active={bleActive} />
        <StatusPill label="GPS" active={gpsFix} />
        <StatusPill label={`CH ${currentChannel}`} active={monitorActive} />
        <StatusPill label="SSE" active={connected} pulse={connected} />
      </div>

      {/* Omni-search */}
      <div className="relative flex-1 max-w-md" onClick={e => e.stopPropagation()}>
        <input
          id="omni-search"
          type="text"
          placeholder="Search devices, alerts, notes... (Cmd+K)"
          value={searchQuery}
          onChange={e => handleSearch(e.target.value)}
          onFocus={() => searchResults.length > 0 && setShowResults(true)}
          className="w-full px-3 py-1 text-xs rounded border outline-none"
          style={{
            background: 'var(--aegis-bg)',
            borderColor: 'var(--aegis-border)',
            color: 'var(--aegis-text)',
          }}
        />
        {showResults && (
          <div className="absolute top-full left-0 right-0 mt-1 rounded border shadow-lg z-50 max-h-64 overflow-auto"
               style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
            {searchResults.map((r, i) => (
              <div key={i} className="px-3 py-1.5 text-xs cursor-pointer hover:opacity-80 flex items-center gap-2"
                   style={{ borderBottom: '1px solid var(--aegis-border)' }}
                   onClick={() => handleResultClick(r)}>
                <span className="px-1.5 py-0.5 rounded text-[10px] font-bold uppercase"
                      style={{
                        background: r.type === 'alert' ? 'var(--aegis-danger)' :
                                    r.type === 'device' ? 'var(--aegis-accent)' : 'var(--aegis-success)',
                        color: '#fff',
                      }}>
                  {r.type}
                </span>
                <span className="truncate">{r.label}</span>
                <span style={{ color: 'var(--aegis-muted)' }} className="text-[10px] truncate">{r.sub}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* PCAP toggle */}
      <button onClick={togglePcap}
              className="px-2 py-1 text-xs rounded border font-medium shrink-0"
              style={{
                background: pcapRecording ? 'var(--aegis-danger)' : 'var(--aegis-bg)',
                borderColor: pcapRecording ? 'var(--aegis-danger)' : 'var(--aegis-border)',
                color: pcapRecording ? '#fff' : 'var(--aegis-text)',
              }}>
        {pcapRecording ? '● REC' : '○ PCAP'}
      </button>

      {/* Theme toggle */}
      <button onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
              title="Toggle theme">
        {theme === 'dark' ? '☀' : '☾'}
      </button>

      {/* Operator */}
      <div className="shrink-0">
        {editingOperator ? (
          <input value={operatorInput}
                 onChange={e => setOperatorInput(e.target.value)}
                 onBlur={saveOperator}
                 onKeyDown={e => e.key === 'Enter' && saveOperator()}
                 autoFocus
                 className="px-2 py-1 text-xs rounded border w-24 outline-none"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-accent)', color: 'var(--aegis-text)' }}
                 placeholder="Operator" />
        ) : (
          <button onClick={() => { setOperatorInput(operator); setEditingOperator(true) }}
                  className="px-2 py-1 text-xs rounded border truncate max-w-[100px]"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}>
            {operator || 'Set Operator'}
          </button>
        )}
      </div>

      {/* System Tray toggle */}
      <button onClick={toggleSystemTray}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{
                background: systemTrayOpen ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                borderColor: systemTrayOpen ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                color: systemTrayOpen ? '#fff' : 'var(--aegis-text)',
              }}
              title="System Tray (Ctrl+,)">
        ⚙
      </button>

      {/* Panel collapse buttons */}
      <button onClick={() => setDeviceCollapsed(!deviceCollapsed)}
              className="px-1.5 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Toggle device panel">
        {deviceCollapsed ? '▶' : '◀'}
      </button>
      <button onClick={() => setTimelineCollapsed(!timelineCollapsed)}
              className="px-1.5 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Toggle timeline panel">
        {timelineCollapsed ? '◀' : '▶'}
      </button>
    </div>
  )
}

function StatusPill({ label, active, pulse }) {
  return (
    <span className="px-1.5 py-0.5 rounded text-[10px] font-medium"
          style={{
            background: active ? 'var(--aegis-success)' : 'var(--aegis-bg)',
            color: active ? '#fff' : 'var(--aegis-muted)',
            border: `1px solid ${active ? 'var(--aegis-success)' : 'var(--aegis-border)'}`,
            animation: pulse ? 'pulse 2s infinite' : 'none',
          }}>
      {label}
    </span>
  )
}
