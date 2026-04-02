import { useState, useRef, useCallback, useEffect } from 'react'
import { showToast } from './ActionToast'
import { useSystemStore } from '../stores/systemStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'
import { apiFetch } from '../hooks/useApi'

export function CommandBar({ onHunt, onBaseline, onExport, onMission, onSetupWizard, onPosture, onOuiStats, onChannelState, onMonitoredNets, onDisconnectStats, onAssetInventory, soundEnabled, onToggleSound }) {
  const connected = useSystemStore(s => s.connected)
  const status = useSystemStore(s => s.status)
  const toggleSystemTray = useSystemStore(s => s.toggleSystemTray)
  const systemTrayOpen = useSystemStore(s => s.systemTrayOpen)
  const theme = useSystemStore(s => s.theme)
  const setTheme = useSystemStore(s => s.setTheme)
  const startReplayPolling = useSystemStore(s => s.startReplayPolling)
  const setSearchQuery = useDeviceStore(s => s.setSearchQuery)
  const searchQuery = useDeviceStore(s => s.searchQuery)
  const deviceCollapsed = useDeviceStore(s => s.panelCollapsed)
  const setDeviceCollapsed = useDeviceStore(s => s.setPanelCollapsed)
  const timelineCollapsed = useEventStore(s => s.panelCollapsed)
  const setTimelineCollapsed = useEventStore(s => s.setPanelCollapsed)
  const alerts = useEventStore(s => s.alerts)
  const reviewedAlerts = useEventStore(s => s.reviewedAlerts)
  const markAllReviewed = useEventStore(s => s.markAllReviewed)

  // Compute unreviewed alert count
  const unreviewedCount = alerts.filter(a => {
    const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
    return !reviewedAlerts.has(key)
  }).length

  const isPcapMode = status?.ingest_mode === 'pcap'
  const [pcapRecording, setPcapRecording] = useState(false)

  // Start replay polling when entering PCAP mode (setup wizard starts replay)
  useEffect(() => {
    if (isPcapMode) startReplayPolling()
  }, [isPcapMode, startReplayPolling])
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

      // Search alerts (also search details and vendor text)
      alerts.forEach(a => {
        if (a.bssid?.toLowerCase().includes(q) || a.anomaly_type?.toLowerCase().includes(q) || a.details?.toLowerCase().includes(q)) {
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
      const result = await apiFetch('/api/pcap/stop', { method: 'POST' }, {
        retries: 1,
        confirm: true,
        allowHttpError: true,
      })
      if (result?.error) {
        showToast(result.error, 'error')
        return
      }
      if (!result) {
        showToast('Failed to stop PCAP recording', 'error')
        return
      }
      setPcapRecording(false)
      showToast('PCAP recording stopped')
    } else {
      const result = await apiFetch('/api/pcap/start', { method: 'POST' }, {
        retries: 1,
        confirm: true,
        allowHttpError: true,
      })
      if (result?.error) {
        showToast(result.error, 'error')
        return
      }
      if (!result) {
        showToast('Failed to start PCAP recording', 'error')
        return
      }
      setPcapRecording(true)
      showToast('PCAP recording started')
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
  const gpsFixType = status?.gps?.fix_type ?? 'none'
  const currentChannel = status?.channel ?? '-'

  const [searchExpanded, setSearchExpanded] = useState(false)
  const searchInputRef = useRef(null)

  // Focus search input when expanded
  useEffect(() => {
    if (searchExpanded && searchInputRef.current) searchInputRef.current.focus()
  }, [searchExpanded])

  return (
    <div className="flex items-center gap-2 px-3 py-1.5 border-b" role="toolbar"
         style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)', overflowX: 'auto', overflowY: 'hidden', scrollbarWidth: 'none', msOverflowStyle: 'none' }}>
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
        <span className="font-bold text-sm tracking-wide" style={{ color: 'var(--aegis-accent-text)' }}>
          AEGIS-6 <span style={{ color: 'var(--aegis-text)', opacity: 0.7 }}>KERNELCON</span>
        </span>
      </div>

      {/* Compact status indicator */}
      <div className="flex items-center gap-2.5 px-2.5 py-1 rounded border text-[10px] mr-2 shrink-0"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg)' }}>
        {isPcapMode ? (
          <>
            <span className="flex items-center gap-1 font-bold" style={{ color: 'var(--aegis-cyan, var(--aegis-accent-text))' }}>
              PCAP REPLAY
            </span>
            <StatusDot active={connected} label="SSE" />
          </>
        ) : (
          <>
            <StatusDot active={monitorActive} label="MON" />
            <StatusDot active={bleActive} label="BLE" />
            <StatusDot active={gpsFix} warn={gpsFixType === 'WiFi'} label="GPS"
              title={gpsFix ? `GPS: ${gpsFixType} fix` + (gpsFixType === 'WiFi' ? ' (approximate)' : '') : 'GPS: no fix'} />
            <span className="flex items-center gap-1" style={{ color: monitorActive ? 'var(--aegis-text)' : 'var(--aegis-muted)', fontWeight: monitorActive ? 600 : 400 }}>
              <span style={{ color: 'var(--aegis-accent)', fontFamily: 'monospace' }}>CH</span> {currentChannel}
            </span>
            <StatusDot active={connected} label="SSE" />
          </>
        )}
      </div>

      {/* Alert counter badge */}
      {unreviewedCount > 0 && (
        <button className="relative flex items-center gap-1 px-2 py-1 text-[11px] rounded border font-medium shrink-0"
                onClick={markAllReviewed}
                title={`${unreviewedCount} unreviewed alert${unreviewedCount !== 1 ? 's' : ''} — click to mark all reviewed`}
                style={{
                  background: unreviewedCount >= 10 ? 'var(--aegis-danger)' : 'var(--aegis-bg)',
                  borderColor: unreviewedCount >= 10 ? 'var(--aegis-danger)' : 'var(--aegis-risk-high)',
                  color: unreviewedCount >= 10 ? '#fff' : 'var(--aegis-risk-high)',
                  animation: unreviewedCount >= 20 ? 'pulse 1.5s infinite' : 'none',
                }}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/>
            <path d="M13.73 21a2 2 0 0 1-3.46 0"/>
          </svg>
          <span className="font-bold">{unreviewedCount > 99 ? '99+' : unreviewedCount}</span>
        </button>
      )}

      {/* Omni-search — icon toggle that expands to input */}
      {searchExpanded ? (
        <div className="relative shrink-0" style={{ width: 260 }} ref={searchContainerRef}>
          <input
            ref={searchInputRef}
            id="omni-search"
            type="text"
            placeholder="Search... (Esc to close)"
            aria-label="Search devices, alerts, and notes"
            aria-expanded={showResults}
            aria-controls={showResults ? 'search-results-list' : undefined}
            aria-activedescendant={activeResultIdx >= 0 ? `search-result-${activeResultIdx}` : undefined}
            role="combobox"
            aria-autocomplete="list"
            value={searchQuery}
            onChange={e => handleSearch(e.target.value)}
            onFocus={() => searchResults.length > 0 && setShowResults(true)}
            onKeyDown={(e) => {
              if (e.key === 'Escape' && !showResults) { setSearchExpanded(false); handleSearch(''); return }
              handleSearchKeyDown(e)
            }}
            onBlur={() => { if (!searchQuery) setTimeout(() => setSearchExpanded(false), 200) }}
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
      ) : (
        <button className="flex items-center px-2 py-1.5 rounded border text-[11px] font-medium shrink-0"
                onClick={() => setSearchExpanded(true)}
                title="Search devices, alerts, notes (Cmd+K)"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
        </button>
      )}

      {/* ── Capture group ── */}
      <div className="flex items-center gap-1 shrink-0">
        <ToolbarBtn onClick={isPcapMode ? undefined : togglePcap} aria-pressed={pcapRecording}
                    active={pcapRecording} danger={pcapRecording}
                    disabled={isPcapMode}
                    style={isPcapMode ? { opacity: 0.35, cursor: 'not-allowed' } : undefined}
                    title={isPcapMode ? 'Disabled in PCAP replay mode' : undefined}
                    icon={<CbIcon d={pcapRecording
                      ? "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm-1 14H9V8h2v8Zm4 0h-2V8h2v8Z"
                      : "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm0 18a8 8 0 1 1 0-16 8 8 0 0 1 0 16Z"} />}
                    label={pcapRecording ? 'REC' : 'PCAP'} />
        <ToolbarBtn onClick={isPcapMode ? undefined : onHunt} accent={!isPcapMode}
                    disabled={isPcapMode}
                    style={isPcapMode ? { opacity: 0.35, cursor: 'not-allowed' } : undefined}
                    title={isPcapMode ? 'Hunt requires live sensors' : undefined}
                    icon={<CbIcon d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z" />}
                    label="Hunt" />
      </div>

      {/* Separator */}
      <div className="w-px h-5 shrink-0" style={{ background: 'var(--aegis-border)' }} />

      {/* ── Config group ── */}
      <div className="flex items-center gap-1 shrink-0">
        <ToolbarBtn onClick={onSetupWizard}
                    icon={<CbIcon d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76Z" />}
                    label="Setup" />
        <ToolbarBtn onClick={onPosture}
                    icon={<CbIcon d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />}
                    label="Posture" />
        <ToolbarBtn onClick={onChannelState}
                    icon={<CbIcon d="M2 20h.01M7 20v-4M12 20v-8M17 20V8M22 4v16" />}
                    label="Channels" />
        <ToolbarBtn onClick={onMonitoredNets}
                    icon={<CbIcon d="M5 12.55a11 11 0 0 1 14.08 0M1.42 9a16 16 0 0 1 21.16 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01" />}
                    label="Networks" />
        <ToolbarBtn onClick={onDisconnectStats}
                    icon={<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M1 1l22 22"/><path d="M16.72 11.06A10.94 10.94 0 0119 12.55"/><path d="M5 12.55a10.94 10.94 0 015.17-2.39"/><path d="M10.71 5.05A16 16 0 0122.56 9"/><path d="M1.42 9a15.91 15.91 0 014.7-2.88"/><path d="M8.53 16.11a6 6 0 016.95 0"/><circle cx="12" cy="20" r="1"/></svg>}
                    label="Deauth" />
        <ToolbarBtn onClick={onOuiStats}
                    icon={<CbIcon d="M9 5H2v7l6.29 6.29c.94.94 2.48.94 3.42 0l3.58-3.58c.94-.94.94-2.48 0-3.42L9 5ZM6 9.01V9" />}
                    label="OUI" />
        <ToolbarBtn onClick={onAssetInventory}
                    icon={<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>}
                    label="Assets" />
        <ToolbarBtn onClick={onBaseline}
                    icon={<CbIcon d="M3 3v18h18M7 16l4-8 4 4 4-8" />}
                    label="Baseline" />
        <ToolbarBtn onClick={onExport}
                    icon={<CbIcon d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3" />}
                    label="Export" />
        <ToolbarBtn onClick={onMission}
                    icon={<CbIcon d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8ZM14 2v6h6M16 13H8M16 17H8M10 9H8" />}
                    label="Mission" />
      </div>

      {/* Separator */}
      <div className="w-px h-5 shrink-0" style={{ background: 'var(--aegis-border)' }} />

      {/* ── Display group ── */}
      <div className="flex items-center gap-1 shrink-0">
        <ToolbarBtn onClick={onToggleSound} active={soundEnabled}
                    style={soundEnabled ? {
                      background: 'var(--aegis-bg3)',
                      borderColor: 'var(--aegis-success)',
                      color: 'var(--aegis-success)',
                    } : undefined}
                    icon={soundEnabled
                      ? <CbIcon d="M11 5 6 9H2v6h4l5 4V5ZM19.07 4.93a10 10 0 0 1 0 14.14M15.54 8.46a5 5 0 0 1 0 7.07" />
                      : <CbIcon d="M11 5 6 9H2v6h4l5 4V5ZM23 9l-6 6M17 9l6 6" />}
                    label={soundEnabled ? 'Sound' : 'Muted'}
                    aria-label={soundEnabled ? 'Mute sound alerts' : 'Enable sound alerts'}
                    aria-pressed={soundEnabled} />
        <ToolbarBtn onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
                    icon={theme === 'dark'
                      ? <CbIcon d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42M12 6a6 6 0 1 0 0 12 6 6 0 0 0 0-12Z" />
                      : <CbIcon d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79Z" />}
                    label={theme === 'dark' ? 'Light' : 'Dark'} />
        <ToolbarBtn onClick={toggleSystemTray} aria-pressed={systemTrayOpen}
                    active={systemTrayOpen} accent={systemTrayOpen}
                    icon={<CbIcon d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2ZM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z" />}
                    label="System" />
      </div>

      {/* Separator */}
      <div className="w-px h-5 shrink-0" style={{ background: 'var(--aegis-border)' }} />

      {/* ── Panel toggles ── */}
      <div className="flex items-center gap-0.5 shrink-0">
        <ToolbarBtn onClick={() => setDeviceCollapsed(!deviceCollapsed)}
                    aria-expanded={!deviceCollapsed} small
                    icon={deviceCollapsed
                      ? <CbIcon d="M13 17l5-5-5-5M6 17l5-5-5-5" size={14} />
                      : <CbIcon d="M11 17l-5-5 5-5M18 17l-5-5 5-5" size={14} />} />
        <ToolbarBtn onClick={() => setTimelineCollapsed(!timelineCollapsed)}
                    aria-expanded={!timelineCollapsed} small
                    icon={timelineCollapsed
                      ? <CbIcon d="M11 17l-5-5 5-5M18 17l-5-5 5-5" size={14} />
                      : <CbIcon d="M13 17l5-5-5-5M6 17l5-5-5-5" size={14} />} />
      </div>
    </div>
  )
}

/** SVG icon helper — wraps a path in a 24x24 viewBox */
function CbIcon({ d, size = 16 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none"
         stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d={d} />
    </svg>
  )
}

/** Toolbar button with icon + optional label */
function ToolbarBtn({ icon, label, active, accent, danger, small, style: styleProp, ...props }) {
  const base = {
    background: active && accent ? 'var(--aegis-accent-bg)' :
                active && danger ? 'var(--aegis-danger)' :
                'var(--aegis-bg)',
    borderColor: active && accent ? 'var(--aegis-accent-bg)' :
                 active && danger ? 'var(--aegis-danger)' :
                 accent ? 'var(--aegis-accent-text)' :
                 'var(--aegis-border)',
    color: active && (accent || danger) ? '#fff' :
           accent ? 'var(--aegis-accent-text)' :
           'var(--aegis-muted)',
  }
  return (
    <button className={`flex items-center gap-1 ${small ? 'px-1.5 py-1' : 'px-2 py-1.5'} text-[11px] rounded border font-medium shrink-0`}
            style={{ ...base, ...styleProp }}
            {...props}>
      {icon}
      {label && <span className="hidden xl:inline">{label}</span>}
    </button>
  )
}

function StatusDot({ active, label, danger, warn, title }) {
  const color = danger && active
    ? 'var(--aegis-danger)'
    : warn && active
      ? 'var(--aegis-warning, #f59e0b)'
      : active ? 'var(--aegis-success)' : 'var(--aegis-border)'
  return (
    <span className="flex items-center gap-1" role="status"
          aria-label={`${label} ${active ? 'active' : 'inactive'}`}
          title={title || `${label} ${active ? 'active' : 'inactive'}`}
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
