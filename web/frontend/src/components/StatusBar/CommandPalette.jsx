import { useState, useRef, useCallback, useEffect, useMemo } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { useSystemStore } from '../../stores/systemStore'
import { firstMac } from '../../utils/formatTime'

/**
 * CommandPalette: unified search with auto-detection + quick actions.
 * Cmd+K focuses the input. Selecting a device/alert enters Investigate.
 *
 * Auto-detection:
 *   - MAC pattern (xx:xx:xx...) → prioritise device BSSID match
 *   - UPPER_SNAKE → prioritise alert anomaly_type match
 *   - ">" prefix   → show only actions
 *   - Otherwise    → fuzzy across all categories
 *
 * Searches: WiFi devices, BLE devices, alerts, investigations, notes, actions.
 */

// ── Query type detection ────────────────────────────────────────

const MAC_RE = /^([0-9a-f]{2}[:\-]){1,5}[0-9a-f]{0,2}$/i
const FULL_MAC_RE = /^([0-9a-f]{2}[:\-]){5}[0-9a-f]{2}$/i
const ALERT_CODE_RE = /^[A-Z][A-Z_]{2,}$/

function detectQueryType(q) {
  const trimmed = q.trim()
  if (trimmed.startsWith('>')) return 'action'
  if (MAC_RE.test(trimmed)) return 'mac'
  if (ALERT_CODE_RE.test(trimmed)) return 'alert_code'
  return 'text'
}

// ── Type badge config ───────────────────────────────────────────

const TYPE_META = {
  device:        { color: 'var(--aegis-accent)',  label: 'WiFi' },
  ble:           { color: 'var(--aegis-purple)',   label: 'BLE' },
  alert:         { color: 'var(--aegis-danger)',   label: 'Alert' },
  investigation: { color: 'var(--aegis-warning)',  label: 'Case' },
  note:          { color: 'var(--aegis-success)',  label: 'Note' },
  action:        { color: 'var(--aegis-muted)',    label: 'Action' },
}

export function CommandPalette() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState([])
  const [open, setOpen] = useState(false)
  const [activeIdx, setActiveIdx] = useState(-1)
  const [recentSearches, setRecentSearches] = useState(() => {
    try { return typeof sessionStorage !== 'undefined' ? JSON.parse(sessionStorage.getItem('aegis-recent-searches') || '[]') : [] } catch { return [] }
  })
  const inputRef = useRef(null)
  const containerRef = useRef(null)
  const debounceRef = useRef(null)

  const enterInvestigate = useUIStore(s => s.enterInvestigate)
  const openSettings = useUIStore(s => s.openSettings)
  const enterMonitor = useUIStore(s => s.enterMonitor)

  // Static actions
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

  // Client-side search for instant results.  A mirror exists server-side
  // at GET /api/search for external consumers.  Keep both in sync.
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
      const raw = value.trim()
      const qType = detectQueryType(raw)
      const q = (qType === 'action' ? raw.slice(1).trim() : raw).toLowerCase()

      if (!q && qType !== 'action') {
        setResults([])
        setOpen(false)
        return
      }

      const found = []

      // ── Actions (> prefix or text match) ─────────────────────
      if (qType === 'action') {
        for (const a of actions) {
          if (!q || a.label.toLowerCase().includes(q)) found.push(a)
        }
        setResults(found.slice(0, 15))
        setOpen(found.length > 0)
        setActiveIdx(-1)
        return
      }

      // Intentional: getState() takes a point-in-time snapshot for search
      // rather than subscribing, since we only need current data per keystroke
      const devices = useDeviceStore.getState().wifiDevices
      const bleDevices = useDeviceStore.getState().bleDevices
      const alerts = useEventStore.getState().alerts
      const notes = useEventStore.getState().notes
      const investigations = useEventStore.getState().investigations || []

      // ── MAC query: prioritise BSSID exact/prefix match ───────
      if (qType === 'mac') {
        // WiFi devices
        for (const d of devices) {
          if (d.bssid?.toLowerCase().includes(q)) {
            const sub = [d.vendor, d.device_subtype_label, d.device_class_label].filter(Boolean).join(' · ')
            found.push({ type: 'device', id: d.bssid, label: d.ssid || d.bssid, sub: sub || d.bssid })
          }
          if (found.length >= 15) break
        }
        // BLE devices
        for (const d of bleDevices) {
          if (d.mac?.toLowerCase().includes(q)) {
            const sub = [d.vendor, d.resolved_identity].filter(Boolean).join(' · ')
            found.push({ type: 'ble', id: d.mac, label: d.name || d.mac, sub: sub || d.mac })
          }
          if (found.length >= 20) break
        }
        // Also show any alerts for this MAC
        for (const a of alerts) {
          if (a.bssid?.toLowerCase().includes(q)) {
            found.push({ type: 'alert', id: a.bssid, label: a.anomaly_type, sub: a.details?.substring(0, 80) })
          }
          if (found.length >= 25) break
        }

        setResults(found.slice(0, 15))
        setOpen(found.length > 0)
        setActiveIdx(-1)
        return
      }

      // ── Alert code query: prioritise anomaly_type match ──────
      if (qType === 'alert_code') {
        for (const a of alerts) {
          if (a.anomaly_type?.toUpperCase().includes(q.toUpperCase())) {
            const dev = devices.find(d => d.bssid === a.bssid)
            const sub = [dev?.vendor, a.bssid, a.details?.substring(0, 60)].filter(Boolean).join(' · ')
            found.push({ type: 'alert', id: a.bssid, label: a.anomaly_type, sub })
          }
          if (found.length >= 15) break
        }
        // Fall through to also search other categories below
      }

      // ── General text: search everything ──────────────────────

      // WiFi devices (by BSSID, SSID, vendor, subtype, class)
      const deviceLimit = found.length >= 10 ? 0 : 10
      if (deviceLimit > 0) {
        for (const d of devices) {
          if (
            d.bssid?.toLowerCase().includes(q) ||
            d.ssid?.toLowerCase().includes(q) ||
            d.vendor?.toLowerCase().includes(q) ||
            d.device_subtype_label?.toLowerCase().includes(q) ||
            d.device_class_label?.toLowerCase().includes(q)
          ) {
            const sub = [d.vendor, d.device_subtype_label, d.bssid].filter(Boolean).join(' · ')
            found.push({ type: 'device', id: d.bssid, label: d.ssid || d.bssid, sub })
          }
          if (found.length >= deviceLimit + 10) break
        }
      }

      // BLE devices (by MAC, name, vendor, resolved identity)
      for (const d of bleDevices) {
        if (
          d.mac?.toLowerCase().includes(q) ||
          d.name?.toLowerCase().includes(q) ||
          d.vendor?.toLowerCase().includes(q) ||
          d.resolved_identity?.toLowerCase().includes(q)
        ) {
          const sub = [d.vendor, d.resolved_identity, d.mac].filter(Boolean).join(' · ')
          found.push({ type: 'ble', id: d.mac, label: d.name || d.mac, sub })
        }
        if (found.length >= 25) break
      }

      // Alerts (skip if alert_code already searched these)
      if (qType !== 'alert_code') {
        const deviceMap = new Map(devices.map(d => [d.bssid, d]))
        for (const a of alerts) {
          const dev = a.bssid ? deviceMap.get(a.bssid) : null
          const vendor = dev?.vendor
          if (
            a.bssid?.toLowerCase().includes(q) ||
            a.anomaly_type?.toLowerCase().includes(q) ||
            a.details?.toLowerCase().includes(q) ||
            vendor?.toLowerCase().includes(q)
          ) {
            const sub = [vendor, a.details?.substring(0, 60), a.bssid].filter(Boolean).join(' · ')
            found.push({ type: 'alert', id: a.bssid, label: a.anomaly_type, sub })
          }
          if (found.length >= 30) break
        }
      }

      // Investigations
      for (const inv of investigations) {
        if (
          inv.title?.toLowerCase().includes(q) ||
          inv.description?.toLowerCase().includes(q)
        ) {
          found.push({
            type: 'investigation',
            id: inv.id,
            label: inv.title,
            sub: `${inv.status || 'open'} · ${inv.item_count || 0} items`,
          })
        }
        if (found.length >= 35) break
      }

      // Notes
      for (const n of notes) {
        if (n.note?.toLowerCase().includes(q)) {
          found.push({ type: 'note', id: n.id || n.note, label: n.note?.substring(0, 60), sub: n.operator })
        }
        if (found.length >= 40) break
      }

      // Actions
      for (const a of actions) {
        if (a.label.toLowerCase().includes(q)) found.push(a)
      }

      // Deduplicate by type+id
      const seen = new Set()
      const deduped = found.filter(r => {
        const key = `${r.type}:${r.id}`
        if (seen.has(key)) return false
        seen.add(key)
        return true
      })

      setResults(deduped.slice(0, 15))
      setOpen(deduped.length > 0)
      setActiveIdx(-1)
    }, 120)
  }, [actions])

  const selectResult = useCallback((result) => {
    if (result.type === 'device' || result.type === 'ble') {
      enterInvestigate('device', firstMac(result.id))
    } else if (result.type === 'alert') {
      enterInvestigate('device', firstMac(result.id))
    } else if (result.type === 'investigation') {
      enterInvestigate('investigation', result.id)
    } else if (result.type === 'action' && result.handler) {
      result.handler()
    }
    // Save to recent searches (max 5, no duplicates)
    if (result.type !== 'action') {
      setRecentSearches(prev => {
        const entry = { type: result.type, id: result.id, label: result.label, sub: result.sub }
        const next = [entry, ...prev.filter(r => r.id !== result.id)].slice(0, 5)
        try { typeof sessionStorage !== 'undefined' && sessionStorage.setItem('aegis-recent-searches', JSON.stringify(next)) } catch {}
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

  // Placeholder adapts to hint about > prefix
  const placeholder = 'Search MAC, SSID, alert… (⌘K) — type > for actions'

  return (
    <div className="relative w-full" ref={containerRef}>
      <input
        ref={inputRef}
        id="omni-search"
        type="text"
        placeholder={placeholder}
        aria-label="Search devices, alerts, notes, investigations, or run commands"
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
          className="absolute top-full left-0 right-0 mt-1 rounded border z-50 max-h-72 overflow-auto"
          style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}
        >
          {results[0]?.recent && (
            <div className="px-3 py-1 text-[10px] font-medium" style={{ color: 'var(--aegis-muted)', borderBottom: '1px solid var(--aegis-border)' }}>
              Recent
            </div>
          )}
          {results.map((r, i) => {
            const meta = TYPE_META[r.type] || { color: 'var(--aegis-muted)', label: r.type }
            return (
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
                  style={{ background: meta.color, color: 'var(--aegis-on-color)' }}
                >
                  {meta.label}
                </span>
                <span className="font-medium shrink-0" style={{ color: 'var(--aegis-text)' }}>{r.label}</span>
                {r.sub && (
                  <span className="text-[11px] truncate min-w-0" style={{ color: 'var(--aegis-muted)' }}>{r.sub}</span>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
