import { create } from 'zustand'

let _selectAbort = null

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

  // --- NEW: History & management state ---
  viewMode: 'live', // 'live' | 'history'
  deviceHistory: {},  // BSSID → accumulated device record (never removed)
  mutedSsids: new Set(),
  authorizedBssids: new Set(),
  historySearchQuery: '',
  historySortField: 'last_seen',
  historySortDesc: true,

  setViewMode: (mode) => set({ viewMode: mode }),
  setHistorySearchQuery: (q) => set({ historySearchQuery: q }),
  setHistorySort: (field, desc) => set({ historySortField: field, historySortDesc: desc }),

  setDevices: (data) => {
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
    // Evict oldest entries if history exceeds 5000
    const keys = Object.keys(history)
    if (keys.length > 5000) {
      const sorted = keys.sort((a, b) => (history[a].last_seen || 0) - (history[b].last_seen || 0))
      const toRemove = sorted.slice(0, keys.length - 5000)
      toRemove.forEach(k => delete history[k])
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
    // Evict oldest entries if history exceeds 5000
    const keys = Object.keys(history)
    if (keys.length > 5000) {
      const sorted = keys.sort((a, b) => (history[a].last_seen || 0) - (history[b].last_seen || 0))
      const toRemove = sorted.slice(0, keys.length - 5000)
      toRemove.forEach(k => delete history[k])
    }
    set({ bleDevices: data, deviceHistory: history })
  },

  setRiskScores: (data) => set({ riskScores: data }),
  setAirsnitch: (data) => set({ airsnitch: data }),
  setMeshStatus: (data) => set({ meshStatus: data }),
  setSearchQuery: (q) => set({ searchQuery: q }),
  setPanelCollapsed: (v) => set({ panelCollapsed: v }),

  // --- Muted SSIDs ---
  setMutedSsids: (ssids) => set({ mutedSsids: new Set(ssids) }),

  fetchMutedSsids: async () => {
    try {
      const res = await fetch('/api/ssid/muted')
      if (res.ok) {
        const data = await res.json()
        set({ mutedSsids: new Set(data.muted || data) })
      }
    } catch (err) {
      console.warn('[deviceStore] fetch muted SSIDs failed:', err.message)
    }
  },

  toggleMuteSsid: async (ssid) => {
    const { mutedSsids } = get()
    const isMuted = mutedSsids.has(ssid)
    try {
      const res = await fetch(isMuted ? '/api/ssid/unmute' : '/api/ssid/mute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ssid }),
      })
      if (res.ok) {
        const next = new Set(mutedSsids)
        isMuted ? next.delete(ssid) : next.add(ssid)
        set({ mutedSsids: next })
      }
    } catch (err) {
      console.error('[deviceStore] toggle mute SSID failed:', err.message)
    }
  },

  // --- Authorization ---
  toggleAuthorize: async (bssid) => {
    const { authorizedBssids } = get()
    const isAuth = authorizedBssids.has(bssid?.toUpperCase())
    try {
      const res = await fetch('/api/authorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bssid, authorized: !isAuth }),
      })
      if (res.ok) {
        const next = new Set(authorizedBssids)
        const key = bssid?.toUpperCase()
        isAuth ? next.delete(key) : next.add(key)
        set({ authorizedBssids: next })
      }
    } catch (err) {
      console.error('[deviceStore] toggle authorize failed:', err.message)
    }
  },

  toggleFilter: (filter) => set((s) => {
    const next = new Set(s.activeFilters)
    next.has(filter) ? next.delete(filter) : next.add(filter)
    return { activeFilters: next }
  }),

  selectDevice: async (bssid) => {
    if (_selectAbort) _selectAbort.abort()
    set({ selectedBssid: bssid, selectedDetail: null })
    if (!bssid) return
    const abort = new AbortController()
    _selectAbort = abort
    try {
      const res = await fetch(`/api/device/${encodeURIComponent(bssid)}/detail`, { signal: abort.signal })
      if (abort.signal.aborted) return
      const data = await res.json()
      set({ selectedDetail: data })
    } catch (err) {
      if (err.name !== 'AbortError') {
        console.error('[deviceStore] fetch device detail failed:', err.message)
      }
    }
  },

  // --- History view ---
  getHistoryDevices: () => {
    const { deviceHistory, historySearchQuery, riskScores, historySortField, historySortDesc, authorizedBssids, mutedSsids } = get()
    const riskMap = {}
    riskScores.forEach(r => { riskMap[r.bssid?.toUpperCase()] = r })

    let devices = Object.values(deviceHistory).map(d => ({
      ...d,
      risk: riskMap[d.bssid?.toUpperCase()]?.score ?? d.risk ?? 0,
      riskLevel: riskMap[d.bssid?.toUpperCase()]?.level ?? 'normal',
      authorized: authorizedBssids.has(d.bssid?.toUpperCase()) || d.authorized,
      isMuted: d.ssid ? mutedSsids.has(d.ssid) : false,
    }))

    if (historySearchQuery) {
      const q = historySearchQuery.toLowerCase()
      devices = devices.filter(d =>
        d.bssid?.toLowerCase().includes(q) ||
        d.ssid?.toLowerCase().includes(q) ||
        d.vendor?.toLowerCase().includes(q) ||
        d.custom_name?.toLowerCase()?.includes(q)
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

    return devices
  },

  // --- Live view (original, with stability fix) ---
  getUnifiedDevices: () => {
    const { wifiDevices, bleDevices, riskScores, searchQuery, activeFilters, airsnitch, authorizedBssids, mutedSsids } = get()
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
        riskLevel: riskMap[key]?.level ?? 'normal',
        riskReasons: riskMap[key]?.reasons ?? [],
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
        riskReasons: [],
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
        return true
      })
    }

    // Apply search
    if (searchQuery) {
      const q = searchQuery.toLowerCase()
      unified = unified.filter(d =>
        d.bssid?.toLowerCase().includes(q) ||
        d.ssid?.toLowerCase().includes(q) ||
        d.vendor?.toLowerCase().includes(q)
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
