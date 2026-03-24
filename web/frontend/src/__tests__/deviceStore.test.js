import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { useDeviceStore } from '../stores/deviceStore'

// Mock apiFetch
vi.mock('../hooks/useApi', () => ({
  apiFetch: vi.fn().mockResolvedValue({ muted: [] }),
}))

describe('deviceStore', () => {
  beforeEach(() => {
    // Reset store between tests
    useDeviceStore.setState({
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
      viewMode: 'live',
      deviceHistory: {},
      mutedSsids: new Set(),
      authorizedBssids: new Set(),
      historySearchQuery: '',
      historySortField: 'last_seen',
      historySortDesc: true,
      mutationLoading: {},
    })
  })

  describe('setDevices', () => {
    it('stores wifi devices', () => {
      const devices = [
        { bssid: 'AA:BB:CC:DD:EE:FF', ssid: 'TestNet', signal_dbm: -55, first_seen: 1000, last_seen: 2000 },
      ]
      useDeviceStore.getState().setDevices(devices)
      expect(useDeviceStore.getState().wifiDevices).toEqual(devices)
    })

    it('merges into device history with uppercase key', () => {
      useDeviceStore.getState().setDevices([
        { bssid: 'aa:bb:cc:dd:ee:ff', ssid: 'Net1', first_seen: 1000, last_seen: 2000 },
      ])
      const history = useDeviceStore.getState().deviceHistory
      expect(history['AA:BB:CC:DD:EE:FF']).toBeDefined()
      expect(history['AA:BB:CC:DD:EE:FF'].type).toBe('wifi')
    })

    it('tracks authorized devices from data', () => {
      useDeviceStore.getState().setDevices([
        { bssid: 'AA:BB:CC:DD:EE:FF', authorized: true },
      ])
      expect(useDeviceStore.getState().authorizedBssids.has('AA:BB:CC:DD:EE:FF')).toBe(true)
    })

    it('preserves first_seen on update', () => {
      useDeviceStore.getState().setDevices([
        { bssid: 'AA:BB:CC:DD:EE:FF', first_seen: 100, last_seen: 200 },
      ])
      useDeviceStore.getState().setDevices([
        { bssid: 'AA:BB:CC:DD:EE:FF', first_seen: 300, last_seen: 400 },
      ])
      const dev = useDeviceStore.getState().deviceHistory['AA:BB:CC:DD:EE:FF']
      expect(dev.first_seen).toBe(100) // original preserved
      expect(dev.last_seen).toBe(400)  // updated
    })

    it('evicts oldest when history exceeds 5000', () => {
      // Pre-fill with 5000 entries
      const history = {}
      for (let i = 0; i < 5000; i++) {
        const mac = `AA:BB:CC:${String(i).padStart(6, '0').match(/.{2}/g).join(':')}`
        history[mac] = { bssid: mac, last_seen: i }
      }
      useDeviceStore.setState({ deviceHistory: history })

      useDeviceStore.getState().setDevices([
        { bssid: 'FF:FF:FF:FF:FF:FF', last_seen: 99999 },
      ])
      const keys = Object.keys(useDeviceStore.getState().deviceHistory)
      expect(keys.length).toBeLessThanOrEqual(5000)
    })
  })

  describe('setBleDevices', () => {
    it('stores BLE devices and merges to history', () => {
      useDeviceStore.getState().setBleDevices([
        { mac: 'AA:BB:CC:DD:EE:01', name: 'BLE Device', rssi: -70, vendor: 'Apple' },
      ])
      expect(useDeviceStore.getState().bleDevices.length).toBe(1)
      const dev = useDeviceStore.getState().deviceHistory['AA:BB:CC:DD:EE:01']
      expect(dev).toBeDefined()
      expect(dev.type).toBe('ble')
      expect(dev.ssid).toBe('BLE Device')
    })
  })

  describe('toggleFilter', () => {
    it('adds and removes filters', () => {
      useDeviceStore.getState().toggleFilter('high_risk')
      expect(useDeviceStore.getState().activeFilters.has('high_risk')).toBe(true)
      useDeviceStore.getState().toggleFilter('high_risk')
      expect(useDeviceStore.getState().activeFilters.has('high_risk')).toBe(false)
    })
  })

  describe('getUnifiedDevices', () => {
    it('combines wifi and BLE devices', () => {
      useDeviceStore.setState({
        wifiDevices: [{ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'WiFi' }],
        bleDevices: [{ mac: 'AA:BB:CC:DD:EE:02', name: 'BLE' }],
      })
      const devices = useDeviceStore.getState().getUnifiedDevices()
      expect(devices.length).toBe(2)
      expect(devices.find(d => d.type === 'wifi')).toBeDefined()
      expect(devices.find(d => d.type === 'ble')).toBeDefined()
    })

    it('enriches with risk scores', () => {
      useDeviceStore.setState({
        wifiDevices: [{ bssid: 'AA:BB:CC:DD:EE:01' }],
        riskScores: [{ bssid: 'AA:BB:CC:DD:EE:01', score: 75, level: 'high', reasons: ['evil_twin'] }],
      })
      const devices = useDeviceStore.getState().getUnifiedDevices()
      expect(devices[0].risk).toBe(75)
      expect(devices[0].riskLevel).toBe('high')
    })

    it('applies search filter', () => {
      useDeviceStore.setState({
        wifiDevices: [
          { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'Office' },
          { bssid: 'AA:BB:CC:DD:EE:02', ssid: 'Guest' },
        ],
        searchQuery: 'office',
      })
      const devices = useDeviceStore.getState().getUnifiedDevices()
      expect(devices.length).toBe(1)
      expect(devices[0].ssid).toBe('Office')
    })

    it('applies active filters', () => {
      useDeviceStore.setState({
        wifiDevices: [
          { bssid: 'AA:BB:CC:DD:EE:01', he_capable: true },
          { bssid: 'AA:BB:CC:DD:EE:02', he_capable: false },
        ],
        activeFilters: new Set(['wifi6']),
      })
      const devices = useDeviceStore.getState().getUnifiedDevices()
      expect(devices.length).toBe(1)
      expect(devices[0].he_capable).toBe(true)
    })

    it('marks muted SSIDs', () => {
      useDeviceStore.setState({
        wifiDevices: [{ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'MutedNet' }],
        mutedSsids: new Set(['MutedNet']),
      })
      const devices = useDeviceStore.getState().getUnifiedDevices()
      expect(devices[0].isMuted).toBe(true)
    })

    it('sorts by risk desc, then age asc', () => {
      useDeviceStore.setState({
        wifiDevices: [
          { bssid: 'AA:BB:CC:DD:EE:01', age_sec: 100 },
          { bssid: 'AA:BB:CC:DD:EE:02', age_sec: 50 },
        ],
        riskScores: [
          { bssid: 'AA:BB:CC:DD:EE:01', score: 30 },
          { bssid: 'AA:BB:CC:DD:EE:02', score: 80 },
        ],
      })
      const devices = useDeviceStore.getState().getUnifiedDevices()
      expect(devices[0].risk).toBe(80)
      expect(devices[1].risk).toBe(30)
    })
  })

  describe('getHistoryDevices', () => {
    it('returns all history devices sorted', () => {
      useDeviceStore.setState({
        deviceHistory: {
          'AA:BB:CC:DD:EE:01': { bssid: 'AA:BB:CC:DD:EE:01', last_seen: 100 },
          'AA:BB:CC:DD:EE:02': { bssid: 'AA:BB:CC:DD:EE:02', last_seen: 200 },
        },
        historySortField: 'last_seen',
        historySortDesc: true,
      })
      const devices = useDeviceStore.getState().getHistoryDevices()
      expect(devices.length).toBe(2)
      expect(devices[0].bssid).toBe('AA:BB:CC:DD:EE:02') // newer first
    })

    it('filters by search query', () => {
      useDeviceStore.setState({
        deviceHistory: {
          'AA:BB:CC:DD:EE:01': { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'Office' },
          'AA:BB:CC:DD:EE:02': { bssid: 'AA:BB:CC:DD:EE:02', ssid: 'Guest' },
        },
        historySearchQuery: 'guest',
      })
      const devices = useDeviceStore.getState().getHistoryDevices()
      expect(devices.length).toBe(1)
      expect(devices[0].ssid).toBe('Guest')
    })
  })

  describe('setMutedSsids / fetchMutedSsids', () => {
    it('setMutedSsids stores a Set', () => {
      useDeviceStore.getState().setMutedSsids(['Net1', 'Net2'])
      expect(useDeviceStore.getState().mutedSsids.has('Net1')).toBe(true)
      expect(useDeviceStore.getState().mutedSsids.size).toBe(2)
    })
  })

  describe('toggleMuteSsid', () => {
    it('adds SSID to muted set on success', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ ok: true })
      const result = await useDeviceStore.getState().toggleMuteSsid('TestSSID')
      expect(result).toBe(true)
      expect(useDeviceStore.getState().mutedSsids.has('TestSSID')).toBe(true)
    })

    it('removes SSID from muted set on success', async () => {
      useDeviceStore.setState({ mutedSsids: new Set(['TestSSID']) })
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ ok: true })
      const result = await useDeviceStore.getState().toggleMuteSsid('TestSSID')
      expect(result).toBe(true)
      expect(useDeviceStore.getState().mutedSsids.has('TestSSID')).toBe(false)
    })

    it('returns false on API failure', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce(null)
      const result = await useDeviceStore.getState().toggleMuteSsid('TestSSID')
      expect(result).toBe(false)
    })
  })

  describe('toggleAuthorize', () => {
    it('adds BSSID to authorized set on success', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ ok: true })
      const result = await useDeviceStore.getState().toggleAuthorize('aa:bb:cc:dd:ee:ff')
      expect(result).toBe(true)
      expect(useDeviceStore.getState().authorizedBssids.has('AA:BB:CC:DD:EE:FF')).toBe(true)
    })
  })
})
