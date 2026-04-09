import { describe, it, expect, vi, beforeEach } from 'vitest'
import { useHuntStore, HUNT_MAC_REGEX } from '../stores/huntStore'

vi.mock('../hooks/useApi', () => ({
  apiFetch: vi.fn().mockResolvedValue({ ok: true }),
}))

vi.mock('../stores/eventStore', () => {
  let huntTelemetry = null
  return {
    useEventStore: {
      getState: () => ({
        huntTelemetry,
        setHuntTelemetry: (v) => { huntTelemetry = v },
      }),
    },
  }
})

describe('huntStore', () => {
  beforeEach(() => {
    useHuntStore.setState({
      targetMac: '',
      targetChannel: '',
      targetType: 'WIFI',
      antennaMode: 'omni',
      audioOn: true,
      errors: {},
      bearingAngle: 0,
      rssiHistory: [],
    })
  })

  describe('HUNT_MAC_REGEX', () => {
    it('matches valid MAC aa:bb:cc:dd:ee:ff', () => {
      expect(HUNT_MAC_REGEX.test('aa:bb:cc:dd:ee:ff')).toBe(true)
    })

    it('matches valid MAC with uppercase', () => {
      expect(HUNT_MAC_REGEX.test('AA:BB:CC:DD:EE:FF')).toBe(true)
    })

    it('rejects invalid MAC not-a-mac', () => {
      expect(HUNT_MAC_REGEX.test('not-a-mac')).toBe(false)
    })

    it('rejects MAC with wrong separators', () => {
      expect(HUNT_MAC_REGEX.test('AA-BB-CC-DD-EE-FF')).toBe(false)
    })

    it('rejects incomplete MAC', () => {
      expect(HUNT_MAC_REGEX.test('AA:BB:CC:DD:EE')).toBe(false)
    })
  })

  describe('setMac', () => {
    it('updates targetMac and clears mac/api errors', () => {
      useHuntStore.setState({ errors: { mac: 'old error', api: 'old api error' } })
      useHuntStore.getState().setMac('AA:BB:CC:DD:EE:FF')
      expect(useHuntStore.getState().targetMac).toBe('AA:BB:CC:DD:EE:FF')
      expect(useHuntStore.getState().errors.mac).toBeUndefined()
      expect(useHuntStore.getState().errors.api).toBeUndefined()
    })
  })

  describe('setChannel', () => {
    it('updates targetChannel and clears channel/api errors', () => {
      useHuntStore.setState({ errors: { channel: 'old error', api: 'old api error' } })
      useHuntStore.getState().setChannel('6')
      expect(useHuntStore.getState().targetChannel).toBe('6')
      expect(useHuntStore.getState().errors.channel).toBeUndefined()
      expect(useHuntStore.getState().errors.api).toBeUndefined()
    })
  })

  describe('validate', () => {
    it('returns empty errors for valid config', () => {
      useHuntStore.setState({ targetMac: 'aa:bb:cc:dd:ee:ff', targetChannel: '6', targetType: 'WIFI' })
      const errors = useHuntStore.getState().validate()
      expect(Object.keys(errors).length).toBe(0)
    })

    it('sets mac error when empty', () => {
      useHuntStore.setState({ targetMac: '' })
      const errors = useHuntStore.getState().validate()
      expect(errors.mac).toBeDefined()
    })

    it('sets mac error for invalid format', () => {
      useHuntStore.setState({ targetMac: 'not-a-mac' })
      const errors = useHuntStore.getState().validate()
      expect(errors.mac).toBeDefined()
    })

    it('sets channel error for out-of-range channel', () => {
      useHuntStore.setState({ targetMac: 'aa:bb:cc:dd:ee:ff', targetChannel: '999' })
      const errors = useHuntStore.getState().validate()
      expect(errors.channel).toBeDefined()
    })

    it('allows empty channel for WIFI', () => {
      useHuntStore.setState({ targetMac: 'aa:bb:cc:dd:ee:ff', targetChannel: '', targetType: 'WIFI' })
      const errors = useHuntStore.getState().validate()
      expect(errors.channel).toBeUndefined()
    })
  })

  describe('updateRssiHistory', () => {
    it('appends to history', () => {
      useHuntStore.getState().updateRssiHistory({ filtered_rssi: -50 })
      expect(useHuntStore.getState().rssiHistory).toEqual([-50])
      useHuntStore.getState().updateRssiHistory({ filtered_rssi: -55 })
      expect(useHuntStore.getState().rssiHistory).toEqual([-50, -55])
    })

    it('ignores rssi <= -100', () => {
      useHuntStore.getState().updateRssiHistory({ filtered_rssi: -100 })
      expect(useHuntStore.getState().rssiHistory).toEqual([])
      useHuntStore.getState().updateRssiHistory({ filtered_rssi: -101 })
      expect(useHuntStore.getState().rssiHistory).toEqual([])
    })

    it('caps history length (slice(-59) + 1 per update)', () => {
      // Pre-populate with 60 entries
      useHuntStore.setState({ rssiHistory: Array.from({ length: 60 }, (_, i) => -50 - i) })
      // Add one more — should still be 60
      useHuntStore.getState().updateRssiHistory({ filtered_rssi: -40 })
      expect(useHuntStore.getState().rssiHistory.length).toBe(60)
      // Most recent entry is the one we just added
      expect(useHuntStore.getState().rssiHistory[59]).toBe(-40)
    })
  })

  describe('resetOnIdle', () => {
    it('clears rssiHistory, bearingAngle, errors', () => {
      useHuntStore.setState({
        rssiHistory: [-50, -55, -60],
        bearingAngle: 45,
        errors: { mac: 'some error' },
      })
      useHuntStore.getState().resetOnIdle()
      expect(useHuntStore.getState().rssiHistory).toEqual([])
      expect(useHuntStore.getState().bearingAngle).toBe(0)
      expect(useHuntStore.getState().errors).toEqual({})
    })
  })

  describe('start', () => {
    it('returns validation error when mac is empty (no API call)', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      useHuntStore.setState({ targetMac: '' })
      const result = await useHuntStore.getState().start()
      expect(result.ok).toBe(false)
      expect(result.kind).toBe('validation')
      expect(apiFetch).not.toHaveBeenCalled()
    })

    it('calls API and returns ok on success', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ ok: true })
      useHuntStore.setState({ targetMac: 'aa:bb:cc:dd:ee:ff', targetChannel: '6', antennaMode: 'omni', audioOn: true })
      const result = await useHuntStore.getState().start()
      expect(result.ok).toBe(true)
      expect(apiFetch).toHaveBeenCalledWith(
        '/api/hunt/start',
        expect.objectContaining({ method: 'POST' }),
        expect.any(Object)
      )
    })

    it('returns api error when API returns error', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ error: 'Device not found' })
      useHuntStore.setState({ targetMac: 'aa:bb:cc:dd:ee:ff', targetChannel: '6' })
      const result = await useHuntStore.getState().start()
      expect(result.ok).toBe(false)
      expect(result.kind).toBe('api')
      expect(result.message).toBe('Device not found')
    })
  })

  describe('stop', () => {
    it('calls API and returns ok', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ ok: true })
      const result = await useHuntStore.getState().stop()
      expect(result.ok).toBe(true)
      expect(apiFetch).toHaveBeenCalledWith(
        '/api/hunt/stop',
        expect.objectContaining({ method: 'POST' }),
        expect.any(Object)
      )
    })

    it('returns error when API returns error', async () => {
      const { apiFetch } = await import('../hooks/useApi')
      apiFetch.mockResolvedValueOnce({ error: 'Hunt not running' })
      const result = await useHuntStore.getState().stop()
      expect(result.ok).toBe(false)
      expect(result.kind).toBe('api')
      expect(result.message).toBe('Hunt not running')
    })
  })
})
