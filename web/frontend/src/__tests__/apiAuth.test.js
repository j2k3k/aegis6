import {
  authFetch,
  buildEventStreamUrl,
  getApiKey,
} from '../lib/apiAuth'

describe('apiAuth', () => {
  beforeEach(() => {
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ ok: true }),
    })
    window.history.replaceState({}, '', '/')
    sessionStorage.clear()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('captures key from URL and stores it in session storage', () => {
    window.history.replaceState({}, '', '/?key=abc123')
    expect(getApiKey()).toBe('abc123')
    expect(sessionStorage.getItem('aegis6.apiKey')).toBe('abc123')
    expect(window.location.search).toBe('')
  })

  it('builds SSE URL with query key', () => {
    sessionStorage.setItem('aegis6.apiKey', 'abc123')
    expect(buildEventStreamUrl('/api/stream')).toBe('/api/stream?key=abc123')
  })

  it('adds X-API-Key header to authFetch', async () => {
    sessionStorage.setItem('aegis6.apiKey', 'abc123')
    await authFetch('/api/test', { method: 'POST' })
    const [, opts] = global.fetch.mock.calls[0]
    expect(opts.headers['x-api-key']).toBe('abc123')
  })
})
