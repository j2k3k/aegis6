import { create } from 'zustand'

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

  setDevices: (data) => set({ wifiDevices: data }),
  setBleDevices: (data) => set({ bleDevices: data }),
  setRiskScores: (data) => set({ riskScores: data }),
  setAirsnitch: (data) => set({ airsnitch: data }),
  setMeshStatus: (data) => set({ meshStatus: data }),
  setSearchQuery: (q) => set({ searchQuery: q }),
  setPanelCollapsed: (v) => set({ panelCollapsed: v }),

  toggleFilter: (filter) => set((s) => {
    const next = new Set(s.activeFilters)
    next.has(filter) ? next.delete(filter) : next.add(filter)
    return { activeFilters: next }
  }),

  selectDevice: async (bssid) => {
    set({ selectedBssid: bssid, selectedDetail: null })
    if (!bssid) return
    try {
      const res = await fetch(`/api/device/${encodeURIComponent(bssid)}/detail`)
      const data = await res.json()
      set({ selectedDetail: data })
    } catch (err) {
      console.error('[deviceStore] fetch device detail failed:', err.message)
    }
  },

  getUnifiedDevices: () => {
    const { wifiDevices, bleDevices, riskScores, searchQuery, activeFilters, airsnitch } = get()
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

    // Sort by risk descending, then by age ascending
    unified.sort((a, b) => b.risk - a.risk || a.age_sec - b.age_sec)

    return unified
  },
}))
