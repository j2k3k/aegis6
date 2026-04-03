/**
 * Shared timestamp formatting and alert helpers.
 *
 * All time formatting reads preferences from uiStore.timePrefs:
 *   - timezone: 'local' | IANA string (e.g. 'America/New_York', 'UTC')
 *   - hour12:   false (24h) | true (12h)
 *   - showUTC:  false | true  — appends UTC time in parentheses
 */
import { useUIStore } from '../stores/uiStore'

const MAC_RE = /[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}/

/**
 * Extract the first valid MAC address from a potentially compound BSSID
 * like "00:14:6c:7e:40:80 + 00:50:f2:82:c7:00". Returns the original
 * string if no MAC pattern is found.
 */
export function firstMac(bssid) {
  if (!bssid) return bssid
  const m = bssid.match(MAC_RE)
  return m ? m[0] : bssid
}

/** Read current time prefs from store (non-reactive, snapshot). */
function getPrefs() {
  try { return useUIStore.getState().timePrefs }
  catch { return { timezone: 'local', hour12: false, showUTC: false } }
}

/** Build Intl options from prefs. */
function tzOption(prefs) {
  return prefs.timezone && prefs.timezone !== 'local' ? prefs.timezone : undefined
}

/**
 * Format a Date as HH:MM:SS (or hh:mm:ss AM/PM) in the configured timezone.
 * Optionally appends UTC.
 */
function fmtTime(d, prefs, includeSeconds = true) {
  const opts = {
    hour: '2-digit',
    minute: '2-digit',
    ...(includeSeconds ? { second: '2-digit' } : {}),
    hour12: prefs.hour12,
    timeZone: tzOption(prefs),
  }
  let result = d.toLocaleTimeString([], opts)

  if (prefs.showUTC) {
    const utcOpts = { ...opts, timeZone: 'UTC' }
    result += ` (${d.toLocaleTimeString([], utcOpts)} UTC)`
  }
  return result
}

/** Parse any supported timestamp into a Date, or null. */
function parseTs(ts) {
  if (!ts) return null
  const d = typeof ts === 'number'
    ? (ts > 1e12 ? new Date(ts) : new Date(ts * 1000))
    : new Date(ts)
  return isNaN(d.getTime()) ? null : d
}

/**
 * Relative time for compact display: "12s ago", "3m ago", or "14:32".
 */
export function formatRelativeTime(ts) {
  const d = parseTs(ts)
  if (!d) return ''
  const sec = Math.round((Date.now() - d.getTime()) / 1000)
  if (sec <= 0) return 'just now'
  if (sec < 60) return `${sec}s ago`
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`
  if (sec < 86400) return `${Math.round(sec / 3600)}h ago`
  if (sec < 604800) return `${Math.round(sec / 86400)}d ago`
  // Older than a week: show date + time
  const prefs = getPrefs()
  return fmtTime(d, prefs, false)
}

/**
 * Absolute time with seconds: "14:32:07".
 */
export function formatAbsoluteTime(ts) {
  const d = parseTs(ts)
  if (!d) return ''
  const prefs = getPrefs()
  return fmtTime(d, prefs, true)
}

/**
 * Clock string for the status bar / context bar.
 * Format: "20:45:18 CDT" or "20:45:18 CDT (01:45:18 UTC)" when showUTC is on.
 * Timezone label always appears right after the local time.
 */
export function formatClock(date) {
  if (!date) date = new Date()
  const prefs = getPrefs()
  const opts = { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: prefs.hour12, timeZone: tzOption(prefs) }
  let result = date.toLocaleTimeString([], opts)
  const tzName = getTimezoneShort(date, prefs)
  if (tzName) result += ` ${tzName}`
  if (prefs.showUTC) {
    const utcOpts = { ...opts, timeZone: 'UTC' }
    result += ` (${date.toLocaleTimeString([], utcOpts)} UTC)`
  }
  return result
}

/** Get short timezone name like "CDT", "EST", "UTC" for the configured zone. */
function getTimezoneShort(date, prefs) {
  try {
    const opts = { timeZoneName: 'short', timeZone: tzOption(prefs) }
    const parts = new Intl.DateTimeFormat([], opts).formatToParts(date)
    const tzPart = parts.find(p => p.type === 'timeZoneName')
    return tzPart ? tzPart.value : null
  } catch { return null }
}

/**
 * Short date + time for table cells: "Jan 15, 14:32".
 */
export function formatDatetime(ts) {
  const d = parseTs(ts)
  if (!d) return ''
  const prefs = getPrefs()
  const opts = {
    month: 'short', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
    hour12: prefs.hour12,
    timeZone: tzOption(prefs),
  }
  let result = d.toLocaleDateString(undefined, opts)
  const tzName = getTimezoneShort(d, prefs)
  if (tzName) result += ` ${tzName}`
  if (prefs.showUTC) {
    const utcOpts = { ...opts, timeZone: 'UTC' }
    result += ` (${d.toLocaleDateString(undefined, utcOpts)} UTC)`
  }
  return result
}

/**
 * Comprehensive timezone list grouped by region.
 * Uses IANA timezone identifiers supported by Intl.DateTimeFormat.
 */
export const TIMEZONE_OPTIONS = [
  // Special
  { value: 'local', label: 'Local (browser)' },
  { value: 'UTC', label: 'UTC' },
  // Americas
  { value: 'America/New_York', label: 'US Eastern (New York)' },
  { value: 'America/Chicago', label: 'US Central (Chicago)' },
  { value: 'America/Denver', label: 'US Mountain (Denver)' },
  { value: 'America/Los_Angeles', label: 'US Pacific (Los Angeles)' },
  { value: 'America/Anchorage', label: 'US Alaska' },
  { value: 'Pacific/Honolulu', label: 'US Hawaii' },
  { value: 'America/Phoenix', label: 'US Arizona (no DST)' },
  { value: 'America/Puerto_Rico', label: 'US Puerto Rico / Atlantic' },
  { value: 'Pacific/Guam', label: 'US Guam / Chamorro' },
  { value: 'America/Toronto', label: 'Canada Eastern (Toronto)' },
  { value: 'America/Winnipeg', label: 'Canada Central (Winnipeg)' },
  { value: 'America/Edmonton', label: 'Canada Mountain (Edmonton)' },
  { value: 'America/Vancouver', label: 'Canada Pacific (Vancouver)' },
  { value: 'America/Halifax', label: 'Canada Atlantic (Halifax)' },
  { value: 'America/St_Johns', label: 'Canada Newfoundland' },
  { value: 'America/Mexico_City', label: 'Mexico City' },
  { value: 'America/Tijuana', label: 'Tijuana' },
  { value: 'America/Bogota', label: 'Bogota' },
  { value: 'America/Lima', label: 'Lima' },
  { value: 'America/Santiago', label: 'Santiago' },
  { value: 'America/Buenos_Aires', label: 'Buenos Aires' },
  { value: 'America/Sao_Paulo', label: 'São Paulo' },
  { value: 'America/Caracas', label: 'Caracas' },
  { value: 'America/Havana', label: 'Havana' },
  { value: 'America/Panama', label: 'Panama' },
  // Europe
  { value: 'Europe/London', label: 'London' },
  { value: 'Europe/Dublin', label: 'Dublin' },
  { value: 'Europe/Lisbon', label: 'Lisbon' },
  { value: 'Europe/Paris', label: 'Paris' },
  { value: 'Europe/Berlin', label: 'Berlin' },
  { value: 'Europe/Madrid', label: 'Madrid' },
  { value: 'Europe/Rome', label: 'Rome' },
  { value: 'Europe/Amsterdam', label: 'Amsterdam' },
  { value: 'Europe/Brussels', label: 'Brussels' },
  { value: 'Europe/Zurich', label: 'Zurich' },
  { value: 'Europe/Vienna', label: 'Vienna' },
  { value: 'Europe/Warsaw', label: 'Warsaw' },
  { value: 'Europe/Prague', label: 'Prague' },
  { value: 'Europe/Stockholm', label: 'Stockholm' },
  { value: 'Europe/Oslo', label: 'Oslo' },
  { value: 'Europe/Copenhagen', label: 'Copenhagen' },
  { value: 'Europe/Helsinki', label: 'Helsinki' },
  { value: 'Europe/Athens', label: 'Athens' },
  { value: 'Europe/Bucharest', label: 'Bucharest' },
  { value: 'Europe/Sofia', label: 'Sofia' },
  { value: 'Europe/Istanbul', label: 'Istanbul' },
  { value: 'Europe/Moscow', label: 'Moscow' },
  { value: 'Europe/Kiev', label: 'Kyiv' },
  { value: 'Europe/Minsk', label: 'Minsk' },
  // Africa
  { value: 'Africa/Cairo', label: 'Cairo' },
  { value: 'Africa/Lagos', label: 'Lagos' },
  { value: 'Africa/Nairobi', label: 'Nairobi' },
  { value: 'Africa/Johannesburg', label: 'Johannesburg' },
  { value: 'Africa/Casablanca', label: 'Casablanca' },
  { value: 'Africa/Accra', label: 'Accra' },
  { value: 'Africa/Addis_Ababa', label: 'Addis Ababa' },
  { value: 'Africa/Dar_es_Salaam', label: 'Dar es Salaam' },
  { value: 'Africa/Tunis', label: 'Tunis' },
  { value: 'Africa/Algiers', label: 'Algiers' },
  // Middle East
  { value: 'Asia/Dubai', label: 'Dubai' },
  { value: 'Asia/Riyadh', label: 'Riyadh' },
  { value: 'Asia/Tehran', label: 'Tehran' },
  { value: 'Asia/Baghdad', label: 'Baghdad' },
  { value: 'Asia/Jerusalem', label: 'Jerusalem' },
  { value: 'Asia/Beirut', label: 'Beirut' },
  { value: 'Asia/Kuwait', label: 'Kuwait' },
  { value: 'Asia/Qatar', label: 'Doha' },
  { value: 'Asia/Muscat', label: 'Muscat' },
  // Asia
  { value: 'Asia/Karachi', label: 'Karachi' },
  { value: 'Asia/Kolkata', label: 'India (Kolkata)' },
  { value: 'Asia/Colombo', label: 'Colombo' },
  { value: 'Asia/Dhaka', label: 'Dhaka' },
  { value: 'Asia/Kathmandu', label: 'Kathmandu' },
  { value: 'Asia/Almaty', label: 'Almaty' },
  { value: 'Asia/Tashkent', label: 'Tashkent' },
  { value: 'Asia/Yangon', label: 'Yangon' },
  { value: 'Asia/Bangkok', label: 'Bangkok' },
  { value: 'Asia/Jakarta', label: 'Jakarta' },
  { value: 'Asia/Ho_Chi_Minh', label: 'Ho Chi Minh' },
  { value: 'Asia/Singapore', label: 'Singapore' },
  { value: 'Asia/Kuala_Lumpur', label: 'Kuala Lumpur' },
  { value: 'Asia/Manila', label: 'Manila' },
  { value: 'Asia/Shanghai', label: 'China (Shanghai)' },
  { value: 'Asia/Hong_Kong', label: 'Hong Kong' },
  { value: 'Asia/Taipei', label: 'Taipei' },
  { value: 'Asia/Seoul', label: 'Seoul' },
  { value: 'Asia/Tokyo', label: 'Tokyo' },
  { value: 'Asia/Vladivostok', label: 'Vladivostok' },
  { value: 'Asia/Kamchatka', label: 'Kamchatka' },
  // Oceania
  { value: 'Australia/Perth', label: 'Perth' },
  { value: 'Australia/Adelaide', label: 'Adelaide' },
  { value: 'Australia/Darwin', label: 'Darwin' },
  { value: 'Australia/Brisbane', label: 'Brisbane' },
  { value: 'Australia/Sydney', label: 'Sydney' },
  { value: 'Australia/Melbourne', label: 'Melbourne' },
  { value: 'Australia/Hobart', label: 'Hobart' },
  { value: 'Pacific/Auckland', label: 'Auckland' },
  { value: 'Pacific/Fiji', label: 'Fiji' },
  { value: 'Pacific/Tongatapu', label: 'Tonga' },
  { value: 'Pacific/Apia', label: 'Samoa' },
  { value: 'Pacific/Noumea', label: 'Noumea' },
  { value: 'Pacific/Port_Moresby', label: 'Port Moresby' },
]
