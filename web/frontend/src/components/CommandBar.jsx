import { useState, useRef, useCallback, useEffect } from 'react'
import { showToast } from './ActionToast'
import { useSystemStore } from '../stores/systemStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'
import { apiFetch } from '../hooks/useApi'

export function CommandBar({ onHunt, onBaseline, onExport, onMission, onSetupWizard, onPosture, soundEnabled, onToggleSound }) {
  const connected = useSystemStore(s => s.connected)
  const status = useSystemStore(s => s.status)
  const toggleSystemTray = useSystemStore(s => s.toggleSystemTray)
  const systemTrayOpen = useSystemStore(s => s.systemTrayOpen)
  const theme = useSystemStore(s => s.theme)
  const setTheme = useSystemStore(s => s.setTheme)
  const setSearchQuery = useDeviceStore(s => s.setSearchQuery)
  const searchQuery = useDeviceStore(s => s.searchQuery)
  const deviceCollapsed = useDeviceStore(s => s.panelCollapsed)
  const setDeviceCollapsed = useDeviceStore(s => s.setPanelCollapsed)
  const timelineCollapsed = useEventStore(s => s.panelCollapsed)
  const setTimelineCollapsed = useEventStore(s => s.setPanelCollapsed)

  const [pcapRecording, setPcapRecording] = useState(false)
  const [searchResults, setSearchResults] = useState([])
  const [showResults, setShowResults] = useState(false)
  const [activeResultIdx, setActiveResultIdx] = useState(-1)
  const debounceRef = useRef(null)
  const searchContainerRef = useRef(null)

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
    setActiveResultIdx(-1)
  }

  const handleSearchKeyDown = useCallback((e) => {
    if (!showResults || searchResults.length === 0) return
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveResultIdx(i => Math.min(i + 1, searchResults.length - 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveResultIdx(i => Math.max(i - 1, 0))
    } else if (e.key === 'Enter' && activeResultIdx >= 0) {
      e.preventDefault()
      handleResultClick(searchResults[activeResultIdx])
    } else if (e.key === 'Escape') {
      setShowResults(false)
      setActiveResultIdx(-1)
    }
  }, [showResults, searchResults, activeResultIdx])

  const togglePcap = async () => {
    if (pcapRecording) {
      await apiFetch('/api/pcap/stop', { method: 'POST' }, { retries: 1 })
      setPcapRecording(false)
    } else {
      await apiFetch('/api/pcap/start', { method: 'POST' }, { retries: 1 })
      setPcapRecording(true)
    }
  }

  // Close search results on click outside (using ref to avoid closing on result clicks)
  useEffect(() => {
    const handler = (e) => {
      if (searchContainerRef.current && !searchContainerRef.current.contains(e.target)) {
        setShowResults(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const monitorActive = status?.monitor_mode ?? false
  const bleActive = status?.ble_active ?? false
  const gpsFix = status?.gps?.fix ?? false
  const currentChannel = status?.channel ?? '-'

  return (
    <div className="flex items-center gap-2 px-3 py-1.5 border-b" role="toolbar"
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

      {/* Compact status indicator */}
      <div className="flex items-center gap-2.5 px-2.5 py-1 rounded border text-[10px] mr-2 shrink-0"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg)' }}>
        <StatusDot active={monitorActive} label="MON" />
        <StatusDot active={bleActive} label="BLE" />
        <StatusDot active={gpsFix} label="GPS" />
        <span className="flex items-center gap-1" style={{ color: monitorActive ? 'var(--aegis-text)' : 'var(--aegis-muted)', fontWeight: monitorActive ? 600 : 400 }}>
          <span style={{ color: 'var(--aegis-accent)', fontFamily: 'monospace' }}>CH</span> {currentChannel}
        </span>
        <StatusDot active={connected} label="SSE" />
      </div>

      {/* Omni-search */}
      <div className="relative flex-1 max-w-md" ref={searchContainerRef}>
        <input
          id="omni-search"
          type="text"
          placeholder="Search devices, alerts, notes... (Cmd+K)"
          aria-label="Search devices, alerts, and notes"
          aria-expanded={showResults}
          aria-controls={showResults ? 'search-results-list' : undefined}
          aria-activedescendant={activeResultIdx >= 0 ? `search-result-${activeResultIdx}` : undefined}
          role="combobox"
          aria-autocomplete="list"
          value={searchQuery}
          onChange={e => handleSearch(e.target.value)}
          onFocus={() => searchResults.length > 0 && setShowResults(true)}
          onKeyDown={handleSearchKeyDown}
          className="w-full px-3 py-1 text-xs rounded border outline-none"
          style={{
            background: 'var(--aegis-bg)',
            borderColor: 'var(--aegis-border)',
            color: 'var(--aegis-text)',
          }}
        />
        {showResults && (
          <div id="search-results-list" role="listbox"
               className="absolute top-full left-0 right-0 mt-1 rounded border shadow-lg z-50 max-h-64 overflow-auto"
               style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
            {searchResults.map((r, i) => (
              <div key={i} id={`search-result-${i}`} role="option"
                   aria-selected={i === activeResultIdx}
                   className="px-3 py-1.5 text-xs cursor-pointer hover:opacity-80 flex items-center gap-2"
                   style={{
                     borderBottom: '1px solid var(--aegis-border)',
                     background: i === activeResultIdx ? 'var(--aegis-bg3)' : 'transparent',
                   }}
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
      <button onClick={togglePcap} aria-pressed={pcapRecording}
              className="px-2 py-1 text-xs rounded border font-medium shrink-0"
              style={{
                background: pcapRecording ? 'var(--aegis-danger)' : 'var(--aegis-bg)',
                borderColor: pcapRecording ? 'var(--aegis-danger)' : 'var(--aegis-border)',
                color: pcapRecording ? '#fff' : 'var(--aegis-text)',
              }}>
        {pcapRecording ? '● REC' : '○ PCAP'}
      </button>

      {/* Hunt mode */}
      <button onClick={onHunt}
              className="px-2 py-1 text-xs rounded border font-bold shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-accent)', color: 'var(--aegis-accent)' }}
              title="Hunt Mode (full-screen device tracking)"
              aria-label="Hunt Mode">
        ⊕
      </button>

      {/* Infrastructure Setup Wizard */}
      <button onClick={onSetupWizard}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Infrastructure Setup Wizard"
              aria-label="Infrastructure Setup Wizard">
        ⊞
      </button>

      {/* Security Posture Dashboard */}
      <button onClick={onPosture}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Security Posture"
              aria-label="Security Posture Dashboard">
        ◉
      </button>

      {/* Baseline */}
      <button onClick={onBaseline}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Baseline Management"
              aria-label="Baseline Management">
        ☰
      </button>

      {/* Export */}
      <button onClick={onExport}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Export & Reports"
              aria-label="Export and Reports">
        ↥
      </button>

      {/* Mission Profiles */}
      <button onClick={onMission}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Mission Profiles (save/load configs)"
              aria-label="Mission Profiles">
        ▣
      </button>

      {/* Sound toggle */}
      <button onClick={onToggleSound}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{
                background: soundEnabled ? 'var(--aegis-warning)' : 'var(--aegis-bg)',
                borderColor: soundEnabled ? 'var(--aegis-warning)' : 'var(--aegis-border)',
                color: soundEnabled ? '#fff' : 'var(--aegis-muted)',
              }}
              title={soundEnabled ? 'Sound alerts ON — click to mute' : 'Sound alerts OFF — click to enable'}
              aria-label={soundEnabled ? 'Mute sound alerts' : 'Enable sound alerts'}
              aria-pressed={soundEnabled}>
        {soundEnabled ? '♪' : '♩'}
      </button>

      {/* Theme toggle */}
      <button onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{
                background: 'var(--aegis-bg)',
                borderColor: 'var(--aegis-border)',
                color: 'var(--aegis-muted)',
              }}
              title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
              aria-label="Toggle theme">
        {theme === 'dark' ? '☀' : '☾'}
      </button>

      {/* System Tray toggle */}
      <button onClick={toggleSystemTray} aria-pressed={systemTrayOpen}
              className="px-2 py-1 text-xs rounded border shrink-0"
              style={{
                background: systemTrayOpen ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                borderColor: systemTrayOpen ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                color: systemTrayOpen ? '#fff' : 'var(--aegis-text)',
              }}
              title="System Tray (Ctrl+,)"
              aria-label="System Tray settings">
        ⚙
      </button>

      {/* Panel collapse buttons */}
      <button onClick={() => setDeviceCollapsed(!deviceCollapsed)}
              className="px-1.5 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Toggle device panel"
              aria-label={deviceCollapsed ? 'Expand device panel' : 'Collapse device panel'}
              aria-expanded={!deviceCollapsed}>
        {deviceCollapsed ? '▶' : '◀'}
      </button>
      <button onClick={() => setTimelineCollapsed(!timelineCollapsed)}
              className="px-1.5 py-1 text-xs rounded border shrink-0"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}
              title="Toggle timeline panel"
              aria-label={timelineCollapsed ? 'Expand timeline panel' : 'Collapse timeline panel'}
              aria-expanded={!timelineCollapsed}>
        {timelineCollapsed ? '◀' : '▶'}
      </button>
    </div>
  )
}

function StatusDot({ active, label, danger }) {
  const color = danger && active ? 'var(--aegis-danger)' : active ? 'var(--aegis-success)' : 'var(--aegis-border)'
  return (
    <span className="flex items-center gap-1" role="status"
          aria-label={`${label} ${active ? 'active' : 'inactive'}`}
          style={{ color: active ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}>
      <span aria-hidden="true" style={{
        width: 10, height: 10, borderRadius: '50%', display: 'inline-block',
        background: color,
        boxShadow: active ? `0 0 6px ${color}` : 'none',
        animation: active ? 'statusPulse 2s ease-in-out infinite' : 'none',
      }} />
      <span style={{ fontWeight: active ? 600 : 400, letterSpacing: '0.02em' }}>{label}</span>
    </span>
  )
}
