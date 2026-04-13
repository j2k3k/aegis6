import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { apiFetch } from '../hooks/useApi'

describe('apiFetch', () => {
  let fetchSpy

  beforeEach(() => {
    fetchSpy = vi.fn()
    global.fetch = fetchSpy
    global.localStorage?.clear?.()
    global.sessionStorage?.clear?.()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.spyOn(console, 'warn').mockImplementation(() => {})
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('returns parsed JSON on success', async () => {
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ data: 42 }),
    })
    const result = await apiFetch('/api/test', {}, { retries: 0 })
    expect(result).toEqual({ data: 42 })
  })

  it('returns text when content-type is not JSON', async () => {
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'text/plain' },
      text: () => Promise.resolve('hello'),
    })
    const result = await apiFetch('/api/test', {}, { retries: 0 })
    expect(result).toBe('hello')
  })

  it('returns null on non-ok response', async () => {
    fetchSpy.mockResolvedValue({
      ok: false,
      status: 404,
      headers: { get: () => 'text/plain' },
      text: () => Promise.resolve('Not found'),
    })
    const result = await apiFetch('/api/test', {}, { retries: 0 })
    expect(result).toBeNull()
  })

  it('returns structured error data when allowHttpError is enabled', async () => {
    fetchSpy.mockResolvedValue({
      ok: false,
      status: 409,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ error: 'Hunt already active' }),
    })
    const result = await apiFetch('/api/test', {}, { retries: 0, allowHttpError: true })
    expect(result).toEqual({ status: 409, error: 'Hunt already active' })
  })

  it('returns null on timeout (AbortError)', async () => {
    fetchSpy.mockRejectedValue(Object.assign(new Error('aborted'), { name: 'AbortError' }))
    const result = await apiFetch('/api/test', {}, { retries: 0, timeout: 1 })
    expect(result).toBeNull()
  })

  it('retries on network error', async () => {
    fetchSpy
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValueOnce({
        ok: true,
        headers: { get: () => 'application/json' },
        json: () => Promise.resolve({ ok: true }),
      })
    const result = await apiFetch('/api/test', {}, { retries: 1, timeout: 5000 })
    expect(result).toEqual({ ok: true })
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })

  it('returns null after exhausting retries', async () => {
    fetchSpy.mockRejectedValue(new Error('network down'))
    const result = await apiFetch('/api/test', {}, { retries: 1, timeout: 5000 })
    expect(result).toBeNull()
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })

  it('passes options to fetch', async () => {
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({}),
    })
    await apiFetch('/api/test', { method: 'POST', body: '{}' }, { retries: 0 })
    const [url, opts] = fetchSpy.mock.calls[0]
    expect(url).toBe('/api/test')
    expect(opts.method).toBe('POST')
    expect(opts.body).toBe('{}')
    expect(opts.signal).toBeDefined()
  })

  it('adds X-API-Key header from in-memory key (XSS hardened)', async () => {
    // setApiKey() stores in memory only — sessionStorage is no longer used.
    const { setApiKey } = await import('../lib/apiAuth')
    setApiKey('secret-key')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({}),
    })
    try {
      await apiFetch('/api/test', {}, { retries: 0 })
      const [, opts] = fetchSpy.mock.calls[0]
      expect(opts.headers['x-api-key']).toBe('secret-key')
    } finally {
      setApiKey('')
    }
  })
})
