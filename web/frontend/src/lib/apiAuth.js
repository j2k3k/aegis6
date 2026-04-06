/**
 * Aegis-6 API Authentication
 *
 * Auth model:
 *   - Browser sessions use cookie-based auth (set by POST /api/auth/login)
 *   - Programmatic clients use X-API-Key header
 *   - EventSource and window.open() use the session cookie automatically
 *
 * Security: API key is held in memory only — never persisted to
 * sessionStorage/localStorage to limit XSS blast radius.
 */

// In-memory only — cleared on tab close, not accessible to storage APIs
let _memoryApiKey = ''

/**
 * Get API key from memory (used for programmatic/header auth).
 */
export function getApiKey() {
  return _memoryApiKey
}

/**
 * Store API key in memory only.
 * @param {string} key
 */
export function setApiKey(key) {
  _memoryApiKey = key || ''
  // Migrate: clear any legacy sessionStorage entry
  try { window.sessionStorage?.removeItem('aegis6.apiKey') } catch {}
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
  // Store in memory only for X-API-Key header on non-cookie paths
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
 * Logout — clear session cookie and in-memory key.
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
 * Key is no longer returned by the server for security.
 * Caller must re-authenticate after this.
 */
export async function rotateKey() {
  const res = await authFetch('/api/auth/rotate', { method: 'POST' })
  if (!res.ok) throw new Error('Key rotation failed')
  const data = await res.json()
  // Key is no longer returned — user must read it from key file
  setApiKey('')
  return data.key_file || '(see key file on disk)'
}

/**
 * Get current API key — no longer exposed via HTTP for security.
 */
export async function getCurrentKey() {
  const res = await authFetch('/api/auth/current_key')
  if (!res.ok) throw new Error('Failed to fetch key')
  const data = await res.json()
  return data.message || data.key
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
