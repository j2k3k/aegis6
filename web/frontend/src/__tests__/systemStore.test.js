import { describe, it, expect, vi, beforeEach } from 'vitest'
import { useSystemStore } from '../stores/systemStore'

vi.mock('../hooks/useApi', () => ({
  apiFetch: vi.fn().mockResolvedValue({ ok: true }),
}))

describe('systemStore', () => {
  beforeEach(() => {
    useSystemStore.setState({
      connected: false,
      status: null,
      services: {},
      theme: 'dark',
      operator: '',
      _setupPrompted: false,
    })
  })

  it('setConnected updates connected state', () => {
    useSystemStore.getState().setConnected(true)
    expect(useSystemStore.getState().connected).toBe(true)
  })

  it('setStatus stores status data', () => {
    useSystemStore.getState().setStatus({ wifi_count: 5 })
    expect(useSystemStore.getState().status.wifi_count).toBe(5)
  })

  it('setStatus marks _setupPrompted on first setup_complete: false', () => {
    useSystemStore.getState().setStatus({ setup_complete: false })
    expect(useSystemStore.getState()._setupPrompted).toBe(true)
  })

  it('setStatus does not re-prompt setup', () => {
    useSystemStore.setState({ _setupPrompted: true })
    useSystemStore.getState().setStatus({ setup_complete: false })
    // _setupPrompted stays true, no change
    expect(useSystemStore.getState()._setupPrompted).toBe(true)
  })

  it('setServices updates services', () => {
    useSystemStore.getState().setServices({ wifi: { status: 'running' } })
    expect(useSystemStore.getState().services.wifi.status).toBe('running')
  })

  it('setTheme updates theme and document attribute', () => {
    document.documentElement.setAttribute = vi.fn()
    useSystemStore.getState().setTheme('light')
    expect(useSystemStore.getState().theme).toBe('light')
    expect(document.documentElement.setAttribute).toHaveBeenCalledWith('data-theme', 'light')
  })

  it('setOperator updates local state and persists to server', async () => {
    const { apiFetch } = await import('../hooks/useApi')
    apiFetch.mockResolvedValueOnce({ ok: true })
    await useSystemStore.getState().setOperator('Jake')
    expect(useSystemStore.getState().operator).toBe('Jake')
    expect(apiFetch).toHaveBeenCalledWith(
      '/api/auth/set_operator',
      expect.objectContaining({ method: 'POST' }),
      expect.any(Object),
    )
  })
})
