/**
 * API fetch wrapper with timeout, retry, and error logging.
 *
 * Usage:
 *   import { apiFetch } from '../hooks/useApi'
 *   const data = await apiFetch('/api/devices')
 *   const data = await apiFetch('/api/auth/set_operator', { method: 'POST', body: JSON.stringify(payload) })
 */
import { authFetch } from '../lib/apiAuth'

const DEFAULT_TIMEOUT_MS = 10_000
const MAX_RETRIES = 2
const RETRY_DELAY_MS = 1000

/**
 * Parse response body as JSON or text.
 * @param {Response} res - Fetch response.
 * @returns {Promise<Object|string>} Parsed body.
 */
async function parseResponseBody(res) {
  const contentType = res.headers.get('content-type') || ''
  if (contentType.includes('application/json')) {
    return await res.json()
  }
  return await res.text()
}

/**
 * Fetch with timeout, retry on network errors, and structured error logging.
 * Returns parsed JSON on success, null on failure.
 * Includes credentials: 'same-origin' for CSRF protection via cookie-based auth.
 * @param {string} url - API endpoint URL.
 * @param {Object} [options={}] - Fetch options (method, headers, body, etc).
 * @param {Object} [opts] - Retry/timeout options.
 * @param {number} [opts.retries=2] - Max retry attempts.
 * @param {number} [opts.timeout=10000] - Request timeout (ms).
 * @param {boolean} [opts.confirm=false] - Add X-Confirm header.
 * @param {boolean} [opts.allowHttpError=false] - Return error response instead of null.
 * @returns {Promise<Object|null>} Parsed response or null on failure.
 */
export async function apiFetch(url, options = {}, {
  retries = MAX_RETRIES,
  timeout = DEFAULT_TIMEOUT_MS,
  confirm = false,
  allowHttpError = false,
  silent = false,
} = {}) {
  if (confirm) {
    options.headers = { ...options.headers, 'X-Confirm': 'yes' }
  }
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeout)

    try {
      const res = await authFetch(url, { ...options, signal: controller.signal })
      clearTimeout(timer)

      if (!res.ok) {
        const body = await parseResponseBody(res).catch(() => '')
        const bodyText = typeof body === 'string' ? body : JSON.stringify(body)
        if (import.meta.env.DEV && !silent) console.error(`[apiFetch] ${url} returned ${res.status}: ${bodyText.slice(0, 200)}`)
        if (allowHttpError) {
          if (body && typeof body === 'object') {
            return { status: res.status, ...body }
          }
          return {
            status: res.status,
            error: bodyText || `Request failed (${res.status})`,
          }
        }
        return null
      }

      return await parseResponseBody(res)
    } catch (err) {
      clearTimeout(timer)

      if (err.name === 'AbortError') {
        if (import.meta.env.DEV) console.error(`[apiFetch] ${url} timed out after ${timeout}ms`)
        return null
      }

      if (attempt < retries) {
        if (import.meta.env.DEV) console.warn(`[apiFetch] ${url} attempt ${attempt + 1} failed, retrying...`)
        await new Promise(r => setTimeout(r, RETRY_DELAY_MS * (attempt + 1)))
        continue
      }

      if (import.meta.env.DEV) console.error(`[apiFetch] ${url} failed after ${retries + 1} attempts: ${err.message}`)
      return null
    }
  }
  return null
}
