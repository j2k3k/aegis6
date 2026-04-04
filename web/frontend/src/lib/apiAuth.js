const SESSION_STORAGE_KEY = 'aegis6.apiKey'

/**
 * Get API key from sessionStorage.
 * Key must be set explicitly via setApiKey() — never extracted from URL params.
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
 * Store API key in sessionStorage. Called from a settings UI or initial config.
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
 * Build SSE stream URL. API key is sent via header in authFetch,
 * NOT as a query param (which leaks to logs/proxies/referrers).
 * For EventSource (which doesn't support custom headers), the backend
 * falls back to Last-Event-ID header or cookie-based auth.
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
  window.open(url, '_blank', 'noopener')
}
