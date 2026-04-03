import { useState, useRef, useCallback, useEffect, useMemo } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { useSystemStore } from '../../stores/systemStore'
import { firstMac } from '../../utils/formatTime'

/**
 * CommandPalette: search devices/alerts/notes + quick actions.
 * Cmd+K focuses the input. Selecting a device/alert enters Investigate.
 * Actions provide access to features removed from the toolbar.
 */
export function CommandPalette() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState([])
  const [open, setOpen] = useState(false)
  const [activeIdx, setActiveIdx] = useState(-1)
  const [recentSearches, setRecentSearches] = useState(() => {
    try { return JSON.parse(sessionStorage.getItem('aegis-recent-searches') || '[]') } catch { return [] }
  })
  const inputRef = useRef(null)
  const containerRef = useRef(null)
  const debounceRef = useRef(null)

  const enterInvestigate = useUIStore(s => s.enterInvestigate)
  const openSettings = useUIStore(s => s.openSettings)
  const enterMonitor = useUIStore(s => s.enterMonitor)

  // Static actions available via command palette
  const actions = useMemo(() => [
    { type: 'action', id: 'settings-hardware', label: 'Open Hardware Settings', handler: () => openSettings('hardware') },
    { type: 'action', id: 'settings-rules', label: 'Open Rules', handler: () => openSettings('rules') },
    { type: 'action', id: 'settings-thresholds', label: 'Open Thresholds', handler: () => openSettings('thresholds') },
    { type: 'action', id: 'settings-services', label: 'Open Services', handler: () => openSettings('services') },
    { type: 'action', id: 'settings-discovery', label: 'Open Discovery', handler: () => openSettings('discovery') },
    { type: 'action', id: 'settings-debug', label: 'Open Debug', handler: () => openSettings('debug') },
    { type: 'action', id: 'monitor', label: 'Go to Monitor', handler: () => enterMonitor() },
    { type: 'action', id: 'export', label: 'Export Report', handler: () => useUIStore.getState().setExportOpen(true) },
    { type: 'action', id: 'mission-save', label: 'Save/Load Mission', handler: () => useUIStore.getState().setMissionOpen(true) },
    { type: 'action', id: 'baseline', label: 'Capture Baseline', handler: () => useUIStore.getState().setBaselineOpen(true) },
    { type: 'action', id: 'theme-toggle', label: 'Toggle Theme', handler: () => {
      const s = useSystemStore.getState()
      s.setTheme(s.theme === 'dark' ? 'light' : 'dark')
    }},
  ], [openSettings, enterMonitor])

  const search = useCallback((value) => {
    setQuery(value)
    if (debounceRef.current) clearTimeout(debounceRef.current)

    if (!value.trim()) {
      setResults([])
      setOpen(false)
      setActiveIdx(-1)
      return
    }

    debounceRef.current = setTimeout(() => {
      const q = value.toLowerCase()
      const devices = useDeviceStore.getState().wifiDevices
      const alerts = useEventStore.getState().alerts
      const notes = useEventStore.getState().notes
      const found = []

      // Search devices by BSSID, SSID, vendor
      for (const d of devices) {
        if (d.bssid?.toLowerCase().includes(q) || d.ssid?.toLowerCase().includes(q) || d.vendor?.toLowerCase().includes(q)) {
          const parts = [d.vendor, d.bssid].filter(Boolean)
          found.push({ type: 'device', id: d.bssid, label: d.ssid || d.bssid, sub: parts.join(' · ') })
        }
        if (found.length >= 20) break
      }

      // Search alerts by type, BSSID, details, and associated vendor
      const deviceMap = new Map(devices.map(d => [d.bssid, d]))
      for (const a of alerts) {
        const dev = a.bssid ? deviceMap.get(a.bssid) : null
        const vendor = dev?.vendor
        if (a.bssid?.toLowerCase().includes(q) || a.anomaly_type?.toLowerCase().includes(q)
            || a.details?.toLowerCase().includes(q) || vendor?.toLowerCase().includes(q)) {
          const parts = [vendor, a.details, a.bssid].filter(Boolean)
          found.push({ type: 'alert', id: a.bssid, label: a.anomaly_type, sub: parts.join(' · ') })
        }
        if (found.length >= 30) break
      }

      // Search notes
      for (const n of notes) {
        if (n.note?.toLowerCase().includes(q)) {
          found.push({ type: 'note', id: n.id || n.note, label: n.note?.substring(0, 60), sub: n.operator })
        }
        if (found.length >= 35) break
      }

      // Search actions
      for (const a of actions) {
        if (a.label.toLowerCase().includes(q)) {
          found.push(a)
        }
      }

      setResults(found.slice(0, 15))
      setOpen(found.length > 0)
      setActiveIdx(-1)
    }, 150)
  }, [actions])

  const selectResult = useCallback((result) => {
    if (result.type === 'device') {
      enterInvestigate('device', firstMac(result.id))
    } else if (result.type === 'alert') {
      enterInvestigate('device', firstMac(result.id))
    } else if (result.type === 'action' && result.handler) {
      result.handler()
    }
    // Save to recent searches (max 5, no duplicates)
    if (result.type !== 'action') {
      setRecentSearches(prev => {
        const entry = { type: result.type, id: result.id, label: result.label, sub: result.sub }
        const next = [entry, ...prev.filter(r => r.id !== result.id)].slice(0, 5)
        try { sessionStorage.setItem('aegis-recent-searches', JSON.stringify(next)) } catch {}
        return next
      })
    }
    setOpen(false)
    setQuery('')
    setResults([])
    setActiveIdx(-1)
    inputRef.current?.blur()
  }, [enterInvestigate])

  const handleKeyDown = useCallback((e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIdx(i => Math.min(i + 1, results.length - 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIdx(i => Math.max(i - 1, 0))
    } else if (e.key === 'Enter' && activeIdx >= 0) {
      e.preventDefault()
      selectResult(results[activeIdx])
    } else if (e.key === 'Escape') {
      setOpen(false)
      setActiveIdx(-1)
      if (!query) inputRef.current?.blur()
      else { setQuery(''); setResults([]) }
    }
  }, [results, activeIdx, selectResult, query])

  // Close on click outside
  useEffect(() => {
    const handler = (e) => {
      if (containerRef.current && !containerRef.current.contains(e.target)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const TYPE_COLORS = {
    device: 'var(--aegis-accent)',
    alert: 'var(--aegis-danger)',
    note: 'var(--aegis-success)',
    action: 'var(--aegis-purple)',
  }

  return (
    <div className="relative w-full" ref={containerRef}>
      <input
        ref={inputRef}
        id="omni-search"
        type="text"
        placeholder="Search or command... (Cmd+K)"
        aria-label="Search devices, alerts, notes, or run commands"
        aria-expanded={open}
        aria-controls={open ? 'palette-results' : undefined}
        aria-activedescendant={activeIdx >= 0 ? `palette-result-${activeIdx}` : undefined}
        role="combobox"
        aria-autocomplete="list"
        value={query}
        onChange={e => search(e.target.value)}
        onFocus={() => {
          if (results.length > 0) setOpen(true)
          else if (!query && recentSearches.length > 0) {
            setResults(recentSearches.map(r => ({ ...r, recent: true })))
            setOpen(true)
          }
        }}
        onKeyDown={handleKeyDown}
        className="w-full px-3 py-1.5 text-xs rounded border outline-none"
        style={{
          background: 'var(--aegis-bg)',
          borderColor: 'var(--aegis-border)',
          color: 'var(--aegis-text)',
        }}
      />
      {open && results.length > 0 && (
        <div
          id="palette-results"
          role="listbox"
          className="absolute top-full left-0 right-0 mt-1 rounded border shadow-lg z-50 max-h-72 overflow-auto"
          style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}
        >
          {results[0]?.recent && (
            <div className="px-3 py-1 text-[10px] font-medium" style={{ color: 'var(--aegis-muted)', borderBottom: '1px solid var(--aegis-border)' }}>
              Recent
            </div>
          )}
          {results.map((r, i) => (
            <div
              key={`${r.type}:${r.id}:${i}`}
              id={`palette-result-${i}`}
              role="option"
              aria-selected={i === activeIdx}
              className="px-3 py-1.5 text-xs cursor-pointer flex items-center gap-2"
              style={{
                borderBottom: '1px solid var(--aegis-border)',
                background: i === activeIdx ? 'var(--aegis-bg3)' : 'transparent',
              }}
              onClick={() => selectResult(r)}
              onMouseEnter={() => setActiveIdx(i)}
            >
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-bold uppercase shrink-0"
                style={{ background: TYPE_COLORS[r.type] || 'var(--aegis-muted)', color: 'var(--aegis-on-color)' }}
              >
                {r.type}
              </span>
              <span className="font-medium shrink-0" style={{ color: 'var(--aegis-text)' }}>{r.label}</span>
              {r.sub && (
                <span className="text-[11px] truncate min-w-0" style={{ color: 'var(--aegis-muted)' }}>{r.sub}</span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
