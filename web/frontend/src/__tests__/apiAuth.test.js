import {
  authFetch,
  buildEventStreamUrl,
  getApiKey,
  setApiKey,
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

  it('does not extract key from URL (security: prevents URL param leaks)', () => {
    window.history.replaceState({}, '', '/?key=abc123')
    expect(getApiKey()).toBe('')
    expect(sessionStorage.getItem('aegis6.apiKey')).toBeNull()
  })

  it('stores and retrieves key via setApiKey/getApiKey', () => {
    setApiKey('abc123')
    expect(getApiKey()).toBe('abc123')
    expect(sessionStorage.getItem('aegis6.apiKey')).toBe('abc123')
  })

  it('clears key when setApiKey called with empty string', () => {
    setApiKey('abc123')
    setApiKey('')
    expect(getApiKey()).toBe('')
  })

  it('builds SSE URL without query key (security fix)', () => {
    setApiKey('abc123')
    expect(buildEventStreamUrl('/api/stream')).toBe('/api/stream')
  })

  it('adds X-API-Key header to authFetch', async () => {
    setApiKey('abc123')
    await authFetch('/api/test', { method: 'POST' })
    const [, opts] = global.fetch.mock.calls[0]
    expect(opts.headers['x-api-key']).toBe('abc123')
  })
})
