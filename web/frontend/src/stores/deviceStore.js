import { create } from 'zustand'
import { apiFetch } from '../hooks/useApi'
import { useSystemStore } from './systemStore'
import { showToast } from '../components/ActionToast'
import { firstMac } from '../utils/formatTime'

let _selectAbort = null

/** Infer device class when backend doesn't provide one. */
function _inferDC(d) {
  return d.device_class || (d.beacon_seen ? 'ap' : d.type === 'ble' ? 'mobile' : 'unknown')
}

/** Apply device-type filter predicates (OR logic). Returns false if device should be excluded. */
function _passesTypeFilters(d, filters) {
  const typeMap = { type_ap: 'ap', type_client: 'client', type_mobile: 'mobile', type_iot: 'iot' }
  const activeTypes = Object.keys(typeMap).filter(k => filters.has(k))
  if (activeTypes.length === 0) return true
  const dc = _inferDC(d)
  return activeTypes.some(k => typeMap[k] === dc)
}

/** O(n) selection of the k-th smallest value using quickselect. */
function _nthSmallest(arr, k) {
  const a = arr.slice() // don't mutate original
  let lo = 0, hi = a.length - 1
  while (lo < hi) {
    const pivot = a[lo + ((hi - lo) >> 1)]
    let i = lo, j = hi
    while (i <= j) {
      while (a[i] < pivot) i++
      while (a[j] > pivot) j--
      if (i <= j) { const tmp = a[i]; a[i] = a[j]; a[j] = tmp; i++; j-- }
    }
    if (k <= j) hi = j
    else if (k >= i) lo = i
    else break
  }
  return a[k - 1] // k is 1-indexed count, so k-1 for the threshold
}

export const useDeviceStore = create((set, get) => ({
  wifiDevices: [],
  bleDevices: [],
  riskScores: [],
  airsnitch: null,
  meshStatus: null,
  selectedBssid: null,
  selectedDetail: null,
  searchQuery: '',
  activeFilters: new Set(),
  panelCollapsed: false,

  // --- History & management state ---
  viewMode: 'live', // 'live' | 'history'
  deviceHistory: {},  // BSSID → accumulated device record (never removed)
  mutedSsids: new Set(),
  authorizedBssids: new Set(),
  // Multi-select for bulk actions
  selectedBssids: new Set(),
  historySearchQuery: '',
  historySortField: 'last_seen',
  historySortDesc: true,
  activeHistoryFilters: new Set(),

  // --- Device class visibility (display-only, independent of ingestion) ---
  // 'show' | 'dim' | 'hide' per device class
  classVisibility: {
    ap: 'show', client: 'show', mobile: 'show', iot: 'show',
    infrastructure: 'show', 'attack-tool': 'show', unknown: 'show',
  },

  // --- Ingestion filter state (fetched from backend) ---
  ingestionFilters: null, // { frame_types: {...}, device_classes: {...}, ble_enabled: bool }

  setClassVisibility: (cls, mode) => set(s => ({
    classVisibility: { ...s.classVisibility, [cls]: mode },
  })),

  cycleClassVisibility: (cls) => set(s => {
    const current = s.classVisibility[cls] || 'show'
    const next = current === 'show' ? 'dim' : current === 'dim' ? 'hide' : 'show'
    return { classVisibility: { ...s.classVisibility, [cls]: next } }
  }),

  fetchIngestionFilters: async () => {
    const data = await apiFetch('/api/ingestion-filters', {}, { silent: true })
    if (data) set({ ingestionFilters: data })
  },

  setIngestionFilters: (filters) => set({ ingestionFilters: filters }),

  // --- Loading states for async mutations ---
  mutationLoading: {},

  setViewMode: (mode) => set({ viewMode: mode }),
  setHistorySearchQuery: (q) => set({ historySearchQuery: q }),
  setHistorySort: (field, desc) => set({ historySortField: field, historySortDesc: desc }),

  setDevices: (data) => {
    // In PCAP mode, if backend sends empty array after replay finishes,
    // keep the last known snapshot so the table isn't blank
    if (data.length === 0 && get().wifiDevices.length > 0) {
      // Cross-store read: check system status to avoid clearing devices after PCAP replay
      const status = useSystemStore.getState().status
      if (status?.ingest_mode === 'pcap') return // keep existing devices
    }

    // Also merge into history
    const history = { ...get().deviceHistory }
    const authorizedBssids = new Set(get().authorizedBssids)
    data.forEach(d => {
      const key = d.bssid?.toUpperCase()
      if (!key) return
      const existing = history[key]
      if (existing) {
        history[key] = {
          ...existing,
          ...d,
          bssid: key,
          type: 'wifi',
          first_seen: existing.first_seen || d.first_seen || Date.now() / 1000,
          last_seen: d.last_seen || Date.now() / 1000,
          frame_count: Math.max(existing.frame_count || 0, d.frame_count || 0),
        }
      } else {
        history[key] = {
          ...d,
          bssid: key,
          type: 'wifi',
          first_seen: d.first_seen || Date.now() / 1000,
          last_seen: d.last_seen || Date.now() / 1000,
        }
      }
      if (d.authorized) authorizedBssids.add(key)
    })
    // Evict oldest entries if history exceeds 5000 (O(n) selection instead of O(n log n) sort)
    const keys = Object.keys(history)
    if (keys.length > 5000) {
      const evictCount = keys.length - 5000
      // Find the evictCount-th smallest last_seen via partial selection
      const times = keys.map(k => history[k].last_seen || 0)
      const threshold = _nthSmallest(times, evictCount)
      let removed = 0
      for (const k of keys) {
        if (removed >= evictCount) break
        if ((history[k].last_seen || 0) <= threshold) {
          delete history[k]
          removed++
        }
      }
    }
    set({ wifiDevices: data, deviceHistory: history, authorizedBssids })
  },

  setBleDevices: (data) => {
    const history = { ...get().deviceHistory }
    data.forEach(d => {
      const key = d.mac?.toUpperCase()
      if (!key) return
      const existing = history[key]
      if (existing) {
        history[key] = {
          ...existing,
          bssid: key,
          ssid: d.name || existing.ssid || '',
          vendor: d.vendor || existing.vendor || '',
          signal_dbm: d.rssi,
          type: 'ble',
          is_rpa: d.is_rpa,
          resolved_identity: d.resolved_identity,
          last_seen: d.last_seen || Date.now() / 1000,
          first_seen: existing.first_seen || Date.now() / 1000,
        }
      } else {
        history[key] = {
          bssid: key,
          ssid: d.name || '',
          vendor: d.vendor || '',
          signal_dbm: d.rssi,
          type: 'ble',
          is_rpa: d.is_rpa,
          resolved_identity: d.resolved_identity,
          first_seen: Date.now() / 1000,
          last_seen: d.last_seen || Date.now() / 1000,
          channel: null,
          security: '',
          he_capable: false,
          authorized: false,
          age_sec: d.age_sec,
        }
      }
    })
    // Evict oldest entries if history exceeds 5000 (O(n) selection instead of O(n log n) sort)
    const keys = Object.keys(history)
    if (keys.length > 5000) {
      const evictCount = keys.length - 5000
      const times = keys.map(k => history[k].last_seen || 0)
      const threshold = _nthSmallest(times, evictCount)
      let removed = 0
      for (const k of keys) {
        if (removed >= evictCount) break
        if ((history[k].last_seen || 0) <= threshold) {
          delete history[k]
          removed++
        }
      }
    }
    set({ bleDevices: data, deviceHistory: history })
  },

  // Track previous risk scores for trend arrows
  prevRiskMap: {},

  setRiskScores: (data) => {
    // Snapshot current scores before overwriting
    const prevMap = {}
    get().riskScores.forEach(r => {
      const key = r.bssid?.toUpperCase()
      if (key) prevMap[key] = r.score ?? 0
    })
    set({ riskScores: data, prevRiskMap: prevMap })
  },
  setAirsnitch: (data) => set({ airsnitch: data }),
  setMeshStatus: (data) => set({ meshStatus: data }),
  setSearchQuery: (q) => set({ searchQuery: q }),
  setPanelCollapsed: (v) => set({ panelCollapsed: v }),

  // --- Muted SSIDs ---
  setMutedSsids: (ssids) => set({ mutedSsids: new Set(ssids) }),

  fetchMutedSsids: async () => {
    const data = await apiFetch('/api/ssid/muted', {}, { retries: 1 })
    if (data) {
      set({ mutedSsids: new Set(data.muted || data) })
    }
  },

  /**
   * Toggle SSID mute. Returns true on success, false on failure.
   */
  toggleMuteSsid: async (ssid) => {
    const { mutedSsids } = get()
    const isMuted = mutedSsids.has(ssid)
    const url = isMuted ? '/api/ssid/unmute' : '/api/ssid/mute'
    set({ mutationLoading: { ...get().mutationLoading, toggleMuteSsid: true } })
    try {
      const result = await apiFetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ssid }),
      }, { retries: 1, confirm: true })
      if (result !== null) {
        const next = new Set(mutedSsids)
        isMuted ? next.delete(ssid) : next.add(ssid)
        set({ mutedSsids: next })
        return true
      }
      return false
    } finally {
      set({ mutationLoading: { ...get().mutationLoading, toggleMuteSsid: false } })
    }
  },

  /**
   * Toggle device authorization. Returns true on success, false on failure.
   */
  toggleAuthorize: async (bssid) => {
    const { authorizedBssids } = get()
    const isAuth = authorizedBssids.has(bssid?.toUpperCase())
    set({ mutationLoading: { ...get().mutationLoading, toggleAuthorize: true } })
    try {
      const result = await apiFetch('/api/authorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bssid, authorized: !isAuth }),
      }, { retries: 1, confirm: true })

      if (result !== null) {
        const next = new Set(authorizedBssids)
        const key = bssid?.toUpperCase()
        if (isAuth) {
          next.delete(key)
        } else {
          next.add(key)

          // Auto-authorized siblings: verified by clock skew or RSSI correlation
          const autoSibs = result.auto_authorized_siblings || []
          for (const sib of autoSibs) {
            next.add((sib.bssid || sib).toUpperCase())
          }
          if (autoSibs.length > 0) {
            const verifications = autoSibs.map(s =>
              `${s.bssid} (${s.verification}: ${(s.evidence || []).join(', ')})`
            ).join('; ')
            showToast(
              `Verified & authorized ${autoSibs.length} related radio${autoSibs.length > 1 ? 's' : ''}: ${verifications}`,
              'success'
            )
          }

          // Unverified siblings: need user review before authorization
          const reviewSibs = result.needs_review_siblings || []
          if (reviewSibs.length > 0) {
            const macs = reviewSibs.map(s => s.bssid).join(', ')
            showToast(
              `Found ${reviewSibs.length} possible related radio${reviewSibs.length > 1 ? 's' : ''} (${macs}) — awaiting clock skew verification. Check device list to review.`,
              'warning'
            )
          }
        }
        set({ authorizedBssids: next })
        return true
      }
      return false
    } finally {
      set({ mutationLoading: { ...get().mutationLoading, toggleAuthorize: false } })
    }
  },

  // ── Multi-select for bulk actions ──
  toggleSelectBssid: (bssid) => set((s) => {
    const next = new Set(s.selectedBssids)
    const key = bssid?.toUpperCase()
    next.has(key) ? next.delete(key) : next.add(key)
    return { selectedBssids: next }
  }),

  selectBssids: (bssids) => set({ selectedBssids: new Set(bssids.map(b => b?.toUpperCase())) }),

  clearSelection: () => set({ selectedBssids: new Set() }),

  bulkAuthorize: async (authorize = true) => {
    const { selectedBssids, authorizedBssids } = get()
    if (selectedBssids.size === 0) return
    set({ mutationLoading: { ...get().mutationLoading, bulkAuthorize: true } })
    try {
      const bssids = Array.from(selectedBssids)
      const result = await apiFetch('/api/authorize/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bssids, authorized: authorize }),
      }, { retries: 1, confirm: true })
      if (result !== null) {
        const next = new Set(authorizedBssids)
        bssids.forEach(b => authorize ? next.add(b) : next.delete(b))
        // Include any auto-authorized siblings
        const autoSibs = result.auto_authorized_siblings || []
        autoSibs.forEach(s => next.add((s.bssid || s).toUpperCase()))
        set({ authorizedBssids: next, selectedBssids: new Set() })
        showToast(
          `${authorize ? 'Authorized' : 'Deauthorized'} ${bssids.length} device${bssids.length > 1 ? 's' : ''}${autoSibs.length ? ` (+${autoSibs.length} related)` : ''}`,
          'success'
        )
      }
    } catch (err) {
      showToast(`Bulk authorize failed: ${err.message}`, 'error')
    } finally {
      set({ mutationLoading: { ...get().mutationLoading, bulkAuthorize: false } })
    }
  },

  toggleFilter: (filter) => set((s) => {
    const next = new Set(s.activeFilters)
    next.has(filter) ? next.delete(filter) : next.add(filter)
    return { activeFilters: next }
  }),

  toggleHistoryFilter: (filter) => set((s) => {
    const next = new Set(s.activeHistoryFilters)
    next.has(filter) ? next.delete(filter) : next.add(filter)
    return { activeHistoryFilters: next }
  }),

  selectDevice: async (rawBssid) => {
    if (_selectAbort) _selectAbort.abort()
    // Sanitize compound MACs like "AA:BB:CC:DD:EE:FF + 11:22:33:44:55:66"
    const bssid = firstMac(rawBssid)
    if (!bssid) { set({ selectedBssid: null, selectedDetail: null }); return }

    // Build partial detail from already-loaded list data so the UI renders immediately
    const { wifiDevices, bleDevices, riskScores } = get()
    const key = bssid.toUpperCase()
    const wDev = wifiDevices.find(d => d.bssid?.toUpperCase() === key)
    const bDev = bleDevices.find(d => d.mac?.toUpperCase() === key)
    const riskEntry = riskScores.find(r => r.bssid?.toUpperCase() === key)
    const partial = {
      bssid,
      vendor: wDev?.vendor || bDev?.vendor || '',
      last_ssid: wDev?.ssid || bDev?.name || '',
      ssid: wDev?.ssid || bDev?.name || '',
      signal_dbm: wDev?.signal_dbm ?? bDev?.rssi ?? null,
      security: wDev?.security || '',
      he_capable: wDev?.he_capable || false,
      device_type: bDev ? 'ble' : (wDev?.device_type || 'WIFI'),
      type: bDev ? 'ble' : 'wifi',
      channel: wDev?.channel ?? null,
      risk: riskEntry || null,
      alerts: [],
      signal_history: [],
      channels_seen: wDev?.channels_seen ? [...wDev.channels_seen] : [],
      ssids_probed: [],
      airsnitch: {},
      _partial: true,  // flag so UI can show a subtle loading indicator
    }
    set({ selectedBssid: bssid, selectedDetail: partial })

    const abort = new AbortController()
    _selectAbort = abort
    try {
      const data = await apiFetch(
        `/api/device/${encodeURIComponent(bssid)}/detail`,
        {},
        { retries: 2, timeout: 30_000 },
      )
      if (abort.signal.aborted) return
      if (data) {
        set({ selectedDetail: data })
      }
      // If null, keep partial — user already sees device info
    } catch (err) {
      if (err.name !== 'AbortError') {
        if (import.meta.env.DEV) console.error('[deviceStore] fetch device detail failed:', err.message)
      }
      // Keep partial detail — better than showing nothing
    }
  },

  // --- History view ---
  getHistoryDevices: () => {
    const { deviceHistory, historySearchQuery, riskScores, historySortField, historySortDesc, authorizedBssids, mutedSsids, activeHistoryFilters, classVisibility } = get()
    const riskMap = {}
    riskScores.forEach(r => { riskMap[r.bssid?.toUpperCase()] = r })

    let devices = Object.values(deviceHistory).map(d => ({
      ...d,
      risk: riskMap[d.bssid?.toUpperCase()]?.score ?? d.risk ?? 0,
      riskLevel: riskMap[d.bssid?.toUpperCase()]?.level ?? 'normal',
      authorized: authorizedBssids.has(d.bssid?.toUpperCase()) || d.authorized,
      isMuted: d.ssid ? mutedSsids.has(d.ssid) : false,
    }))

    // Apply history filters
    if (activeHistoryFilters.size > 0) {
      devices = devices.filter(d => {
        if (activeHistoryFilters.has('high_risk') && d.risk < 40) return false
        if (activeHistoryFilters.has('wifi6') && !d.he_capable) return false
        if (activeHistoryFilters.has('unauth') && d.authorized) return false
        if (activeHistoryFilters.has('hidden') && d.ssid && d.ssid !== '<hidden>') return false
        if (activeHistoryFilters.has('new') && (d.age_sec ?? Infinity) > 300) return false
        if (activeHistoryFilters.has('ble_rpa') && !d.is_rpa) return false
        if (activeHistoryFilters.has('muted') && !d.isMuted) return false
        if (!_passesTypeFilters(d, activeHistoryFilters)) return false
        return true
      })
    }

    if (historySearchQuery) {
      const q = historySearchQuery.toLowerCase()
      devices = devices.filter(d =>
        d.bssid?.toLowerCase().includes(q) ||
        d.ssid?.toLowerCase().includes(q) ||
        d.vendor?.toLowerCase().includes(q) ||
        d.custom_name?.toLowerCase()?.includes(q) ||
        d.device_subtype_label?.toLowerCase()?.includes(q) ||
        d.device_class_label?.toLowerCase()?.includes(q) ||
        d.country_name?.toLowerCase()?.includes(q) ||
        d.country_code?.toLowerCase()?.includes(q)
      )
    }

    // Stable sort: primary field + BSSID tiebreaker
    devices.sort((a, b) => {
      let cmp = 0
      const fa = a[historySortField], fb = b[historySortField]
      if (typeof fa === 'number' && typeof fb === 'number') {
        cmp = fa - fb
      } else if (typeof fa === 'string' && typeof fb === 'string') {
        cmp = fa.localeCompare(fb)
      } else {
        cmp = (fa ?? 0) > (fb ?? 0) ? 1 : -1
      }
      if (cmp === 0) cmp = (a.bssid || '').localeCompare(b.bssid || '')
      return historySortDesc ? -cmp : cmp
    })

    // Apply device-class visibility (dim/hide) — matches live view behavior
    devices = devices.reduce((acc, d) => {
      const dc = _inferDC(d)
      const vis = classVisibility[dc] || 'show'
      if (vis === 'hide') return acc
      acc.push(vis === 'dim' ? { ...d, _dimmed: true } : d)
      return acc
    }, [])

    return devices
  },

  // --- Live view (original, with stability fix) ---
  getUnifiedDevices: () => {
    const { wifiDevices, bleDevices, riskScores, searchQuery, activeFilters, airsnitch, authorizedBssids, mutedSsids, prevRiskMap, classVisibility } = get()
    const riskMap = {}
    riskScores.forEach(r => { riskMap[r.bssid?.toUpperCase()] = r })

    const snMap = {}
    if (airsnitch?.seq_anomalies) {
      airsnitch.seq_anomalies.forEach(a => { snMap[a.mac?.toUpperCase()] = a })
    }

    let unified = []

    // WiFi devices
    wifiDevices.forEach(d => {
      const key = d.bssid?.toUpperCase()
      unified.push({
        ...d,
        type: 'wifi',
        risk: riskMap[key]?.score ?? 0,
        prevRisk: prevRiskMap[key] ?? null,
        riskLevel: riskMap[key]?.level ?? 'normal',
        riskFactors: riskMap[key]?.factors ?? [],
        snAnomalies: snMap[key]?.sn_anomalies ?? 0,
        rssiJumps: snMap[key]?.rssi_jumps ?? 0,
        authorized: authorizedBssids.has(key) || d.authorized,
        isMuted: d.ssid ? mutedSsids.has(d.ssid) : false,
      })
    })

    // BLE devices
    bleDevices.forEach(d => {
      unified.push({
        bssid: d.mac,
        ssid: d.name || '',
        vendor: d.vendor || '',
        signal_dbm: d.rssi,
        dist_ft: d.distance_m ? Math.round(d.distance_m * 3.281) : null,
        channel: null,
        security: '',
        he_capable: false,
        anomaly_type: '',
        authorized: false,
        age_sec: d.age_sec,
        type: 'ble',
        is_rpa: d.is_rpa,
        resolved_identity: d.resolved_identity,
        risk: 0,
        riskLevel: 'normal',
        riskFactors: [],
        snAnomalies: 0,
        rssiJumps: 0,
        isMuted: false,
      })
    })

    // Apply filters
    if (activeFilters.size > 0) {
      unified = unified.filter(d => {
        if (activeFilters.has('high_risk') && d.risk < 40) return false
        if (activeFilters.has('wifi6') && !d.he_capable) return false
        if (activeFilters.has('unauth') && d.authorized) return false
        if (activeFilters.has('hidden') && d.ssid && d.ssid !== '<hidden>') return false
        if (activeFilters.has('new') && d.age_sec > 300) return false
        if (activeFilters.has('ble_rpa') && !d.is_rpa) return false
        if (activeFilters.has('muted') && !d.isMuted) return false
        if (!_passesTypeFilters(d, activeFilters)) return false
        return true
      })
    }

    // Apply class visibility (HIDE removes, DIM marks, SHOW keeps normal)
    unified = unified.reduce((acc, d) => {
      const dc = _inferDC(d)
      const vis = classVisibility[dc] || 'show'
      if (vis === 'hide') return acc
      acc.push(vis === 'dim' ? { ...d, _dimmed: true } : d)
      return acc
    }, [])

    // Apply search (includes device_subtype_label and device_class_label)
    if (searchQuery) {
      const q = searchQuery.toLowerCase()
      unified = unified.filter(d =>
        d.bssid?.toLowerCase().includes(q) ||
        d.ssid?.toLowerCase().includes(q) ||
        d.vendor?.toLowerCase().includes(q) ||
        d.device_subtype_label?.toLowerCase().includes(q) ||
        d.device_class_label?.toLowerCase().includes(q) ||
        d.country_name?.toLowerCase().includes(q) ||
        d.country_code?.toLowerCase().includes(q)
      )
    }

    // Stable sort: risk desc → age asc → BSSID tiebreaker
    unified.sort((a, b) => {
      const riskCmp = b.risk - a.risk
      if (riskCmp !== 0) return riskCmp
      const ageCmp = (a.age_sec ?? 0) - (b.age_sec ?? 0)
      if (ageCmp !== 0) return ageCmp
      return (a.bssid || '').localeCompare(b.bssid || '')
    })

    return unified
  },
}))
