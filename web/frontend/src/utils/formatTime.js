/**
 * Shared timestamp formatting for alerts, events, and tickers.
 */

/**
 * Relative time for compact display: "12s ago", "3m ago", or "14:32".
 */
export function formatRelativeTime(ts) {
  if (!ts) return ''
  try {
    const d = new Date(typeof ts === 'number' ? ts * 1000 : ts)
    const sec = Math.round((Date.now() - d.getTime()) / 1000)
    if (sec < 60) return `${sec}s ago`
    if (sec < 3600) return `${Math.round(sec / 60)}m ago`
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  } catch {
    return ''
  }
}

/**
 * Absolute time with seconds: "14:32:07".
 */
export function formatAbsoluteTime(ts) {
  if (!ts) return ''
  try {
    const d = new Date(typeof ts === 'number' ? ts * 1000 : ts)
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch {
    return ''
  }
}
