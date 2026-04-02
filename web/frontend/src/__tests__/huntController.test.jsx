import { act, renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { useEventStore } from '../stores/eventStore'
import { useHuntController } from '../hooks/useHuntController'
import { apiFetch } from '../hooks/useApi'

vi.mock('../hooks/useApi', () => ({
  apiFetch: vi.fn(),
}))

describe('useHuntController', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    useEventStore.setState({
      huntTelemetry: null,
    })
  })

  it('tracks hunt telemetry from the global event store', async () => {
    const { result } = renderHook(() => useHuntController({ historyLimit: 3 }))

    await act(async () => {
      useEventStore.getState().setHuntTelemetry({
        state: 'tracking',
        filtered_rssi: -55,
        bearing: { scan_history: [] },
        bearing_lock: {},
      })
    })

    expect(result.current.isActive).toBe(true)
    expect(result.current.rssiHistory).toEqual([-55])

    await act(async () => {
      useEventStore.getState().setHuntTelemetry({
        state: 'tracking',
        filtered_rssi: -50,
        bearing: { scan_history: [] },
        bearing_lock: {},
      })
      useEventStore.getState().setHuntTelemetry({
        state: 'tracking',
        filtered_rssi: -45,
        bearing: { scan_history: [] },
        bearing_lock: {},
      })
      useEventStore.getState().setHuntTelemetry({
        state: 'tracking',
        filtered_rssi: -40,
        bearing: { scan_history: [] },
        bearing_lock: {},
      })
    })

    expect(result.current.rssiHistory).toEqual([-50, -45, -40])
  })

  it('validates MAC address before calling the API', async () => {
    const { result } = renderHook(() => useHuntController())

    await act(async () => {
      result.current.setMac('not-a-mac')
    })

    let response
    await act(async () => {
      response = await result.current.startHunt()
    })

    expect(response.ok).toBe(false)
    expect(response.kind).toBe('validation')
    expect(apiFetch).not.toHaveBeenCalled()
    expect(result.current.errors.mac).toContain('Invalid format')
  })

  it('marks hunt active immediately after a successful start', async () => {
    apiFetch.mockResolvedValue({ status: 'started' })
    const { result } = renderHook(() => useHuntController())

    await act(async () => {
      result.current.setMac('aa:bb:cc:dd:ee:ff')
    })

    let response
    await act(async () => {
      response = await result.current.startHunt()
    })

    expect(response.ok).toBe(true)
    expect(result.current.isActive).toBe(true)
    expect(useEventStore.getState().huntTelemetry).toMatchObject({
      state: 'acquiring',
      antenna_mode: 'omni',
      target: {
        mac: 'aa:bb:cc:dd:ee:ff',
        channel: 0,
        device_type: 'WIFI',
      },
    })
  })

  it('marks telemetry idle when stop succeeds', async () => {
    apiFetch.mockResolvedValue({ status: 'stopped' })
    const { result } = renderHook(() => useHuntController())

    await act(async () => {
      useEventStore.getState().setHuntTelemetry({
        state: 'tracking',
        filtered_rssi: -52,
        bearing: { scan_history: [] },
        bearing_lock: {},
      })
    })

    await act(async () => {
      await result.current.stopHunt()
    })

    expect(useEventStore.getState().huntTelemetry).toMatchObject({ state: 'idle', target: null })
    expect(result.current.rssiHistory).toEqual([])
  })

  it('clears stale RSSI history when telemetry returns to idle from elsewhere', async () => {
    const { result } = renderHook(() => useHuntController())

    await act(async () => {
      useEventStore.getState().setHuntTelemetry({
        state: 'tracking',
        filtered_rssi: -52,
        bearing: { scan_history: [] },
        bearing_lock: {},
      })
    })

    expect(result.current.rssiHistory).toEqual([-52])

    await act(async () => {
      useEventStore.getState().setHuntTelemetry({ state: 'idle' })
    })

    expect(result.current.rssiHistory).toEqual([])
  })
})
