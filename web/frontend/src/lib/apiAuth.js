const SESSION_STORAGE_KEY = 'aegis6.apiKey'

function syncApiKeyFromUrl() {
  if (typeof window === 'undefined') return ''
  const url = new URL(window.location.href)
  const key = url.searchParams.get('key') || ''
  if (!key) {
    return ''
  }
  try {
    window.sessionStorage?.setItem(SESSION_STORAGE_KEY, key)
  } catch {}
  url.searchParams.delete('key')
  const cleaned = `${url.pathname}${url.search}${url.hash}`
  window.history.replaceState({}, document.title, cleaned)
  return key
}

export function getApiKey() {
  const urlKey = syncApiKeyFromUrl()
  if (urlKey) return urlKey
  if (typeof window === 'undefined') return ''
  try {
    return window.sessionStorage?.getItem(SESSION_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

export function withApiKeyHeaders(headers = {}) {
  const merged = new Headers(headers)
  const key = getApiKey()
  if (key && !merged.has('X-API-Key')) {
    merged.set('X-API-Key', key)
  }
  return Object.fromEntries(merged.entries())
}

export function buildEventStreamUrl(path) {
  const key = getApiKey()
  if (!key || typeof window === 'undefined') return path
  const url = new URL(path, window.location.origin)
  url.searchParams.set('key', key)
  return `${url.pathname}${url.search}${url.hash}`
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
  window.open(buildEventStreamUrl(url), '_blank', 'noopener')
}
