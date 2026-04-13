import { create } from 'zustand'
import { apiFetch } from '../hooks/useApi'
import { useEventStore } from './eventStore'

const HUNT_MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/

// ── Hunt History (localStorage) ──────────────────────────────────
const HISTORY_KEY = 'aegis-hunt-history'
const HISTORY_MAX = 10

function loadHuntHistory() {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]').slice(0, HISTORY_MAX)
  } catch { return [] }
}

function saveHuntHistory(history) {
  try { localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, HISTORY_MAX))) } catch {}
}

function addToHuntHistory({ mac, channel, vendor, ssid, peakRssi }) {
  const history = loadHuntHistory().filter(h => h.mac !== mac)
  history.unshift({ mac, channel, vendor, ssid, peakRssi, lastHunted: Date.now() })
  saveHuntHistory(history)
  return history.slice(0, HISTORY_MAX)
}

function clearHuntHistory() {
  try { localStorage.removeItem(HISTORY_KEY) } catch {}
}

const DEFAULT_BEARING = {
  scanning: false,
  antenna_mode: 'omni',
  sample_count: 0,
  estimated_bearing: null,
  bearing_confidence: 0,
  scan_history: [],
}

const DEFAULT_BEARING_LOCK = { active: false }

const ANTENNA_GUIDANCE_TIPS = {
  omni: 'Walk toward stronger signal. For bearing: face different directions - lowest RSSI means target is behind you.',
  directional: 'Rotate the antenna slowly 360 degrees. The dashboard will show peak bearing. Walk that direction, then scan again from a new position to triangulate.',
}

/**
 * Get the first validation error message.
 * @param {Object} errors - Error object with mac, channel, or api keys.
 * @returns {string} Error message.
 */
function firstErrorMessage(errors) {
  if (errors.mac) return errors.mac
  if (errors.channel) return errors.channel
  if (errors.api) return errors.api
  return 'Invalid hunt configuration'
}

/**
 * Build optimistic telemetry state for hunt session.
 * @param {Object} current - Current telemetry state.
 * @param {{mac: string, channel: number, deviceType: string, antennaMode: string, audioEnabled: boolean}} opts - Hunt config.
 * @returns {Object} Telemetry object with defaults merged.
 */
function buildOptimisticTelemetry(current, { mac, channel, deviceType, antennaMode, audioEnabled }) {
  const existingTarget = current?.target || {}
  return {
    state: current?.state && current.state !== 'idle' ? current.state : 'acquiring',
    target: {
      mac,
      channel,
      device_type: deviceType,
      ssid: existingTarget.ssid || '',
      vendor: existingTarget.vendor || '',
      identity_id: existingTarget.identity_id || null,
      reason: existingTarget.reason || '',
    },
    raw_rssi: current?.raw_rssi ?? -100,
    filtered_rssi: current?.filtered_rssi ?? -100,
    rssi_velocity: current?.rssi_velocity ?? 0,
    trend: current?.trend ?? 'stable',
    zone: current?.zone ?? 'very_far',
    sample_rate: current?.sample_rate ?? 0,
    samples_total: current?.samples_total ?? 0,
    duration_sec: current?.duration_sec ?? 0,
    peak_rssi: current?.peak_rssi ?? -100,
    audio_enabled: audioEnabled,
    audio_interval_ms: current?.audio_interval_ms ?? 2000,
    antenna_mode: antennaMode,
    bearing: {
      ...DEFAULT_BEARING,
      ...(current?.bearing || {}),
      antenna_mode: antennaMode,
    },
    bearing_lock: {
      ...DEFAULT_BEARING_LOCK,
      ...(current?.bearing_lock || {}),
    },
    heatmap_trail: current?.heatmap_trail || [],
    antenna_guidance: {
      tip: ANTENNA_GUIDANCE_TIPS[antennaMode] || ANTENNA_GUIDANCE_TIPS.omni,
    },
  }
}

// ── Cross-store bridge: hunt telemetry lives in eventStore ──────
// Centralized here so the coupling is explicit and grep-able.
/**
 * Get hunt telemetry from event store.
 * @returns {Object|null} Hunt telemetry object.
 */
function _getTelemetry() { return useEventStore.getState().huntTelemetry }

/**
 * Set hunt telemetry in event store.
 * @param {Object|null} value - Telemetry state.
 * @returns {void}
 */
function _setTelemetry(value) { useEventStore.getState().setHuntTelemetry(value) }

/**
 * @typedef {Object} HuntState
 * @property {string} targetMac - Target device MAC address.
 * @property {string} targetChannel - WiFi channel number.
 * @property {'WIFI'|'BLE'} targetType - Device type.
 * @property {'omni'|'directional'} antennaMode - Antenna mode.
 * @property {boolean} audioOn - Audio feedback enabled.
 * @property {Object} errors - Validation errors by field.
 * @property {number} bearingAngle - Current bearing angle (0-360).
 * @property {number[]} rssiHistory - RSSI samples (max 60).
 */

export const useHuntStore = create((set, get) => ({
  targetMac: '',
  targetChannel: '',
  targetType: 'WIFI',
  antennaMode: 'omni',
  audioOn: true,
  errors: {},
  bearingAngle: 0,
  rssiHistory: [],
  huntHistory: loadHuntHistory(),

  /**
   * Set target MAC and clear related errors.
   * @param {string} value - MAC address.
   * @returns {void}
   */
  setMac: (value) => set(s => ({
    targetMac: value,
    errors: { ...s.errors, mac: undefined, api: undefined },
  })),

  /**
   * Set target channel and clear related errors.
   * @param {string} value - Channel number.
   * @returns {void}
   */
  setChannel: (value) => set(s => ({
    targetChannel: value,
    errors: { ...s.errors, channel: undefined, api: undefined },
  })),

  /**
   * Set target device type.
   * @param {'WIFI'|'BLE'} type - Device type.
   * @returns {void}
   */
  setTargetType: (type) => set({ targetType: type }),

  /**
   * Set antenna mode.
   * @param {'omni'|'directional'} mode - Antenna mode.
   * @returns {void}
   */
  setAntennaMode: (mode) => set({ antennaMode: mode }),

  /**
   * Set audio feedback enabled.
   * @param {boolean} on - Audio state.
   * @returns {void}
   */
  setAudioOn: (on) => set({ audioOn: on }),

  /**
   * Auto-detect channel from device history when MAC changes.
   * @param {string} mac - MAC address to look up.
   * @returns {Promise<void>}
   */
  autoDetectChannel: async (mac) => {
    if (!HUNT_MAC_REGEX.test(mac.trim())) return
    try {
      const data = await apiFetch(`/api/device/${encodeURIComponent(mac.trim().toLowerCase())}/detail`)
      if (data?.channel && data.channel > 0) {
        set({ targetChannel: String(data.channel), channelAutoDetected: true })
      }
    } catch {}
  },

  channelAutoDetected: false,

  /**
   * Quick-hunt: pre-fill MAC/channel/vendor/ssid and auto-start.
   * Called from mesh context menu, monitor rows, alert cards, etc.
   * @param {{mac: string, channel?: number, vendor?: string, ssid?: string, type?: string}} opts
   * @returns {Promise<{ok: boolean, message?: string}>}
   */
  quickHunt: async ({ mac, channel, vendor, ssid, type }) => {
    set({
      targetMac: mac,
      targetChannel: channel ? String(channel) : '',
      targetType: type || 'WIFI',
      audioOn: true,
      errors: {},
    })
    // Auto-detect channel if not provided
    if (!channel) await get().autoDetectChannel(mac)
    // Start immediately
    return get().start({ vendor, ssid })
  },

  /**
   * Load a target from hunt history into setup form.
   * @param {Object} entry - History entry.
   */
  loadFromHistory: (entry) => {
    set({
      targetMac: entry.mac,
      targetChannel: entry.channel ? String(entry.channel) : '',
      errors: {},
    })
  },

  /**
   * Clear hunt history from localStorage.
   */
  clearHistory: () => {
    clearHuntHistory()
    set({ huntHistory: [] })
  },

  /**
   * Validate hunt parameters (MAC, channel).
   * @returns {Object} Validation errors.
   */
  validate: () => {
    const { targetMac, targetType, targetChannel } = get()
    const nextErrors = {}
    if (!targetMac.trim()) nextErrors.mac = 'MAC address is required'
    else if (!HUNT_MAC_REGEX.test(targetMac.trim())) nextErrors.mac = 'Invalid format -- use aa:bb:cc:dd:ee:ff'

    if (targetType === 'WIFI' && targetChannel.trim()) {
      const channel = parseInt(targetChannel, 10)
      if (Number.isNaN(channel) || channel < 1 || channel > 233) {
        nextErrors.channel = 'Channel must be 1-233'
      }
    }

    set({ errors: nextErrors })
    return nextErrors
  },

  /**
   * Update RSSI history from hunt telemetry (keeps last 60 samples).
   * @param {Object} telemetry - Hunt telemetry object.
   * @returns {void}
   */
  updateRssiHistory: (telemetry) => {
    if (!telemetry) return
    const filteredRssi = Number(telemetry.filtered_rssi)
    if (Number.isFinite(filteredRssi) && filteredRssi > -100 && filteredRssi <= 0) {
      set(s => ({
        rssiHistory: [...s.rssiHistory.slice(-59), filteredRssi],
      }))
    }
  },

  /**
   * Reset hunt state when idle.
   * @returns {void}
   */
  resetOnIdle: () => {
    set({ rssiHistory: [], bearingAngle: 0, errors: {} })
  },

  /**
   * Start hunt session with current parameters.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  start: async (extraContext) => {
    const { targetMac, targetChannel, targetType, antennaMode, audioOn, validate } = get()
    const nextErrors = validate()
    if (Object.keys(nextErrors).length > 0) {
      return { ok: false, message: firstErrorMessage(nextErrors), kind: 'validation' }
    }

    const mac = targetMac.trim().toLowerCase()
    const channel = parseInt(targetChannel, 10) || 0

    const data = await apiFetch('/api/hunt/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mac,
        channel,
        device_type: targetType,
        audio: audioOn,
        antenna_mode: antennaMode,
        vendor: extraContext?.vendor || undefined,
        ssid: extraContext?.ssid || undefined,
      }),
    }, { retries: 1, confirm: true, allowHttpError: true })

    if (data?.error) {
      set(s => ({ errors: { ...s.errors, api: data.error } }))
      return { ok: false, message: data.error, kind: 'api' }
    }
    if (!data) {
      const message = 'Failed to start hunt'
      set(s => ({ errors: { ...s.errors, api: message } }))
      return { ok: false, message, kind: 'network' }
    }

    // Save to hunt history
    const history = addToHuntHistory({
      mac, channel, vendor: extraContext?.vendor || '', ssid: extraContext?.ssid || '', peakRssi: null,
    })

    set({ errors: {}, rssiHistory: [], bearingAngle: 0, huntHistory: history, channelAutoDetected: false })
    _setTelemetry(
      buildOptimisticTelemetry(_getTelemetry(), {
        mac,
        channel,
        deviceType: targetType,
        antennaMode,
        audioEnabled: audioOn,
      })
    )
    return { ok: true, data }
  },

  /**
   * Stop hunt session.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  stop: async () => {
    const data = await apiFetch('/api/hunt/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to stop hunt', kind: 'network' }

    set({ errors: {}, rssiHistory: [], bearingAngle: 0 })
    _setTelemetry({
      state: 'idle', target: null,
      bearing: DEFAULT_BEARING,
      bearing_lock: DEFAULT_BEARING_LOCK,
    })
    return { ok: true, data }
  },

  /**
   * Start bearing scan with current antenna mode.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  startBearingScan: async () => {
    const { antennaMode } = get()
    set({ bearingAngle: 0 })
    const data = await apiFetch('/api/hunt/bearing/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ antenna_mode: antennaMode }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to start bearing sweep', kind: 'network' }

    const current = _getTelemetry()
    if (current) {
      _setTelemetry({
        ...current,
        antenna_mode: data.antenna_mode || antennaMode,
        bearing: {
          ...DEFAULT_BEARING,
          ...(current.bearing || {}),
          scanning: true,
          sample_count: 0,
          antenna_mode: data.antenna_mode || antennaMode,
        },
      })
    }
    return { ok: true, data }
  },

  /**
   * Record a bearing sample at current angle.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  feedBearingSample: async () => {
    const { bearingAngle } = get()
    const data = await apiFetch('/api/hunt/bearing/sample', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ angle: bearingAngle }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to record bearing sample', kind: 'network' }

    const current = _getTelemetry()
    if (current) {
      const currentBearing = current.bearing || DEFAULT_BEARING
      _setTelemetry({
        ...current,
        bearing: {
          ...DEFAULT_BEARING,
          ...currentBearing,
          scanning: true,
          sample_count: (currentBearing.sample_count || 0) + 1,
        },
      })
    }
    set(s => ({ bearingAngle: (s.bearingAngle + 15) % 360 }))
    return { ok: true, data }
  },

  /**
   * Stop bearing scan and compute estimated bearing.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  stopBearingScan: async () => {
    const { antennaMode } = get()
    const data = await apiFetch('/api/hunt/bearing/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to stop bearing sweep', kind: 'network' }

    const current = _getTelemetry()
    if (current) {
      const currentBearing = current.bearing || DEFAULT_BEARING
      const nextScanHistory = [...(currentBearing.scan_history || []), ...(data ? [data] : [])].slice(-3)
      _setTelemetry({
        ...current,
        bearing: {
          ...DEFAULT_BEARING,
          ...currentBearing,
          scanning: false,
          sample_count: 0,
          antenna_mode: data.method || currentBearing.antenna_mode || antennaMode,
          estimated_bearing: data.bearing_deg ?? currentBearing.estimated_bearing ?? null,
          bearing_confidence: data.confidence ?? currentBearing.bearing_confidence ?? 0,
          scan_history: nextScanHistory,
        },
      })
    }
    return { ok: true, data }
  },

  /**
   * Start bearing lock on computed bearing.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  startBearingLock: async () => {
    const data = await apiFetch('/api/hunt/bearing/lock/start', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to lock bearing', kind: 'network' }

    const current = _getTelemetry()
    if (current) {
      _setTelemetry({
        ...current,
        bearing_lock: {
          ...DEFAULT_BEARING_LOCK,
          active: true,
          bearing_deg: data.bearing_deg,
          confidence: data.confidence,
          initial_rssi: data.initial_rssi,
          current_rssi: data.initial_rssi,
          delta_rssi: 0,
          guidance: 'hold',
        },
      })
    }
    return { ok: true, data }
  },

  /**
   * Stop bearing lock.
   * @returns {Promise<{ok: boolean, message: string, kind: string, data?: Object}>} Result.
   */
  stopBearingLock: async () => {
    const data = await apiFetch('/api/hunt/bearing/lock/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to release bearing lock', kind: 'network' }

    const current = _getTelemetry()
    if (current) {
      _setTelemetry({
        ...current,
        bearing_lock: { active: false },
      })
    }
    return { ok: true, data }
  },
}))

// Re-export regex for validation in other components
export { HUNT_MAC_REGEX }
