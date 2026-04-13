import {
  authFetch,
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
    // Security hardening: API key is held in memory only, NOT persisted to
    // sessionStorage (limits XSS blast radius). The test now asserts the
    // opposite of the original behavior.
    expect(sessionStorage.getItem('aegis6.apiKey')).toBeNull()
  })

  it('clears any legacy sessionStorage entry on setApiKey', () => {
    sessionStorage.setItem('aegis6.apiKey', 'legacy-value')
    setApiKey('new-key')
    expect(sessionStorage.getItem('aegis6.apiKey')).toBeNull()
  })

  it('clears key when setApiKey called with empty string', () => {
    setApiKey('abc123')
    setApiKey('')
    expect(getApiKey()).toBe('')
  })

  it('adds X-API-Key header to authFetch', async () => {
    setApiKey('abc123')
    await authFetch('/api/test', { method: 'POST' })
    const [, opts] = global.fetch.mock.calls[0]
    expect(opts.headers['x-api-key']).toBe('abc123')
  })
})
