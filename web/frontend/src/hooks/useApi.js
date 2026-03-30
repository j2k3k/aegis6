/**
 * API fetch wrapper with timeout, retry, and error logging.
 *
 * Usage:
 *   import { apiFetch } from '../hooks/useApi'
 *   const data = await apiFetch('/api/devices')
 *   const data = await apiFetch('/api/auth/set_operator', { method: 'POST', body: JSON.stringify(payload) })
 */

const DEFAULT_TIMEOUT_MS = 10_000
const MAX_RETRIES = 2
const RETRY_DELAY_MS = 1000

/**
 * Fetch with timeout, retry on network errors, and structured error logging.
 * Returns parsed JSON on success, null on failure.
 * Includes credentials: 'same-origin' for CSRF protection via cookie-based auth.
 */
export async function apiFetch(url, options = {}, { retries = MAX_RETRIES, timeout = DEFAULT_TIMEOUT_MS, confirm = false } = {}) {
  if (confirm) {
    options.headers = { ...options.headers, 'X-Confirm': 'yes' }
  }
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeout)

    try {
      const res = await fetch(url, { ...options, credentials: 'same-origin', signal: controller.signal })
      clearTimeout(timer)

      if (!res.ok) {
        const body = await res.text().catch(() => '')
        console.error(`[apiFetch] ${url} returned ${res.status}: ${body.slice(0, 200)}`)
        return null
      }

      const contentType = res.headers.get('content-type') || ''
      if (contentType.includes('application/json')) {
        return await res.json()
      }
      return await res.text()
    } catch (err) {
      clearTimeout(timer)

      if (err.name === 'AbortError') {
        console.error(`[apiFetch] ${url} timed out after ${timeout}ms`)
        return null
      }

      if (attempt < retries) {
        console.warn(`[apiFetch] ${url} attempt ${attempt + 1} failed, retrying...`)
        await new Promise(r => setTimeout(r, RETRY_DELAY_MS * (attempt + 1)))
        continue
      }

      console.error(`[apiFetch] ${url} failed after ${retries + 1} attempts: ${err.message}`)
      return null
    }
  }
  return null
}
