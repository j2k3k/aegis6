/**
 * Aegis-6 API Authentication
 *
 * Auth model:
 *   - Browser sessions use cookie-based auth (set by POST /api/auth/login)
 *   - Programmatic clients use X-API-Key header
 *   - EventSource and window.open() use the session cookie automatically
 */

const SESSION_STORAGE_KEY = 'aegis6.apiKey'

/**
 * Get API key from sessionStorage (used for programmatic/header auth).
 */
export function getApiKey() {
  if (typeof window === 'undefined') return ''
  try {
    return window.sessionStorage?.getItem(SESSION_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

/**
 * Store API key in sessionStorage.
 * @param {string} key
 */
export function setApiKey(key) {
  try {
    if (key) {
      window.sessionStorage?.setItem(SESSION_STORAGE_KEY, key)
    } else {
      window.sessionStorage?.removeItem(SESSION_STORAGE_KEY)
    }
  } catch {}
}

export function withApiKeyHeaders(headers = {}) {
  const merged = new Headers(headers)
  const key = getApiKey()
  if (key && !merged.has('X-API-Key')) {
    merged.set('X-API-Key', key)
  }
  return Object.fromEntries(merged.entries())
}

/**
 * Build SSE stream URL. With cookie-based auth, no special handling needed —
 * the browser sends the session cookie automatically with EventSource.
 */
export function buildEventStreamUrl(path) {
  if (typeof window === 'undefined') return path
  return path
}

export function authFetch(url, options = {}) {
  return fetch(url, {
    ...options,
    headers: withApiKeyHeaders(options.headers),
    credentials: 'same-origin',
  })
}

/**
 * Login with API key — sets a session cookie for subsequent requests.
 * Returns { authenticated: true } on success, throws on failure.
 */
export async function login(apiKey) {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ key: apiKey }),
  })
  if (!res.ok) {
    const data = await res.json().catch(() => ({}))
    throw new Error(data.error || `Login failed (${res.status})`)
  }
  // Also store in sessionStorage for X-API-Key header on non-cookie paths
  setApiKey(apiKey)
  return res.json()
}

/**
 * Check if auth is required and whether the current session is valid.
 */
export async function checkAuth() {
  const res = await fetch('/api/auth/check', { credentials: 'same-origin' })
  if (!res.ok) return { auth_required: true, authenticated: false }
  return res.json()
}

/**
 * Logout — clear session cookie.
 */
export async function logout() {
  setApiKey('')
  await fetch('/api/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
  })
}

/**
 * Rotate API key — generates new key, invalidates all sessions.
 * Caller must re-authenticate after this.
 */
export async function rotateKey() {
  const res = await authFetch('/api/auth/rotate', { method: 'POST' })
  if (!res.ok) throw new Error('Key rotation failed')
  const data = await res.json()
  setApiKey(data.key)
  return data.key
}

/**
 * Get current API key (requires authenticated session).
 */
export async function getCurrentKey() {
  const res = await authFetch('/api/auth/current_key')
  if (!res.ok) throw new Error('Failed to fetch key')
  const data = await res.json()
  return data.key
}

export async function downloadApiFile(url, fallbackName) {
  const res = await authFetch(url)
  if (!res.ok) {
    throw new Error(String(res.status))
  }
  const blob = await res.blob()
  const disposition = res.headers.get('Content-Disposition')
  const filename = disposition?.match(/filename="?(.+?)"?$/)?.[1] || fallbackName
  const link = document.createElement('a')
  const objectUrl = URL.createObjectURL(blob)
  link.href = objectUrl
  link.download = filename
  link.click()
  URL.revokeObjectURL(objectUrl)
  return filename
}

export function openApiDocument(url) {
  // Cookie-based auth means window.open() works for authenticated routes
  window.open(url, '_blank', 'noopener')
}
