import { useEffect, useRef, useState } from 'react'
import { apiFetch } from './useApi'
import { useEventStore } from '../stores/eventStore'

export const HUNT_MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/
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

function firstErrorMessage(errors) {
  if (errors.mac) return errors.mac
  if (errors.channel) return errors.channel
  if (errors.api) return errors.api
  return 'Invalid hunt configuration'
}

function buildOptimisticTelemetry(current, {
  mac,
  channel,
  deviceType,
  antennaMode,
  audioEnabled,
}) {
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

export function useHuntController({ initialMac = '', historyLimit = 60 } = {}) {
  const telemetry = useEventStore(s => s.huntTelemetry)
  const setHuntTelemetry = useEventStore(s => s.setHuntTelemetry)

  const [targetMac, setTargetMac] = useState(initialMac)
  const [targetChannel, setTargetChannel] = useState('')
  const [targetType, setTargetType] = useState('WIFI')
  const [antennaMode, setAntennaMode] = useState('omni')
  const [audioOn, setAudioOn] = useState(true)
  const [errors, setErrors] = useState({})
  const [bearingAngle, setBearingAngle] = useState(0)
  const rssiHistoryRef = useRef([])

  useEffect(() => {
    setTargetMac(initialMac || '')
  }, [initialMac])

  useEffect(() => {
    const filteredRssi = Number(telemetry?.filtered_rssi)
    if (Number.isFinite(filteredRssi) && filteredRssi > -100) {
      rssiHistoryRef.current = [
        ...rssiHistoryRef.current.slice(-(historyLimit - 1)),
        filteredRssi,
      ]
    }
  }, [historyLimit, telemetry])

  useEffect(() => {
    if (telemetry?.state !== 'idle') return
    if (rssiHistoryRef.current.length > 0) {
      rssiHistoryRef.current = []
    }
    setBearingAngle(0)
    setErrors(prev => (Object.keys(prev).length > 0 ? {} : prev))
  }, [telemetry?.state])

  const patchTelemetry = (updater) => {
    const current = useEventStore.getState().huntTelemetry
    const next = updater(current)
    if (next) {
      setHuntTelemetry(next)
    }
  }

  const setMac = (value) => {
    setTargetMac(value)
    setErrors(prev => ({ ...prev, mac: undefined, api: undefined }))
  }

  const setChannel = (value) => {
    setTargetChannel(value)
    setErrors(prev => ({ ...prev, channel: undefined, api: undefined }))
  }

  const validate = () => {
    const nextErrors = {}
    if (!targetMac.trim()) nextErrors.mac = 'MAC address is required'
    else if (!HUNT_MAC_REGEX.test(targetMac.trim())) nextErrors.mac = 'Invalid format — use aa:bb:cc:dd:ee:ff'

    if (targetType === 'WIFI' && targetChannel.trim()) {
      const channel = parseInt(targetChannel, 10)
      if (Number.isNaN(channel) || channel < 1 || channel > 233) {
        nextErrors.channel = 'Channel must be 1-233'
      }
    }

    setErrors(nextErrors)
    return nextErrors
  }

  const startHunt = async () => {
    const nextErrors = validate()
    if (Object.keys(nextErrors).length > 0) {
      return { ok: false, message: firstErrorMessage(nextErrors), kind: 'validation' }
    }

    const data = await apiFetch('/api/hunt/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mac: targetMac.trim().toLowerCase(),
        channel: parseInt(targetChannel, 10) || 0,
        device_type: targetType,
        audio: audioOn,
        antenna_mode: antennaMode,
      }),
    }, { retries: 1, confirm: true, allowHttpError: true })

    if (data?.error) {
      setErrors(prev => ({ ...prev, api: data.error }))
      return { ok: false, message: data.error, kind: 'api' }
    }
    if (!data) {
      const message = 'Failed to start hunt'
      setErrors(prev => ({ ...prev, api: message }))
      return { ok: false, message, kind: 'network' }
    }

    setErrors({})
    rssiHistoryRef.current = []
    setBearingAngle(0)
    setHuntTelemetry(buildOptimisticTelemetry(useEventStore.getState().huntTelemetry, {
      mac: targetMac.trim().toLowerCase(),
      channel: parseInt(targetChannel, 10) || 0,
      deviceType: targetType,
      antennaMode,
      audioEnabled: audioOn,
    }))
    return { ok: true, data }
  }

  const stopHunt = async () => {
    const data = await apiFetch('/api/hunt/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      return { ok: false, message: data.error, kind: 'api' }
    }
    if (!data) {
      return { ok: false, message: 'Failed to stop hunt', kind: 'network' }
    }
    setErrors({})
    setHuntTelemetry({ state: 'idle', target: null, bearing: DEFAULT_BEARING, bearing_lock: DEFAULT_BEARING_LOCK })
    rssiHistoryRef.current = []
    setBearingAngle(0)
    return { ok: true, data }
  }

  const startBearingScan = async () => {
    setBearingAngle(0)
    const data = await apiFetch('/api/hunt/bearing/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ antenna_mode: antennaMode }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to start bearing sweep', kind: 'network' }
    patchTelemetry(current => {
      if (!current) return null
      return {
        ...current,
        antenna_mode: data.antenna_mode || antennaMode,
        bearing: {
          ...DEFAULT_BEARING,
          ...(current.bearing || {}),
          scanning: true,
          sample_count: 0,
          antenna_mode: data.antenna_mode || antennaMode,
        },
      }
    })
    return { ok: true, data }
  }

  const feedBearingSample = async () => {
    const data = await apiFetch('/api/hunt/bearing/sample', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ angle: bearingAngle }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to record bearing sample', kind: 'network' }
    patchTelemetry(current => {
      if (!current) return null
      const currentBearing = current.bearing || DEFAULT_BEARING
      return {
        ...current,
        bearing: {
          ...DEFAULT_BEARING,
          ...currentBearing,
          scanning: true,
          sample_count: (currentBearing.sample_count || 0) + 1,
        },
      }
    })
    setBearingAngle(prev => (prev + 15) % 360)
    return { ok: true, data }
  }

  const stopBearingScan = async () => {
    const data = await apiFetch('/api/hunt/bearing/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to stop bearing sweep', kind: 'network' }
    patchTelemetry(current => {
      if (!current) return null
      const currentBearing = current.bearing || DEFAULT_BEARING
      const nextScanHistory = [...(currentBearing.scan_history || []), data].slice(-3)
      return {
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
      }
    })
    return { ok: true, data }
  }

  const startBearingLock = async () => {
    const data = await apiFetch('/api/hunt/bearing/lock/start', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to lock bearing', kind: 'network' }
    patchTelemetry(current => {
      if (!current) return null
      return {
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
      }
    })
    return { ok: true, data }
  }

  const stopBearingLock = async () => {
    const data = await apiFetch('/api/hunt/bearing/lock/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) return { ok: false, message: data.error, kind: 'api' }
    if (!data) return { ok: false, message: 'Failed to release bearing lock', kind: 'network' }
    patchTelemetry(current => {
      if (!current) return null
      return {
        ...current,
        bearing_lock: { active: false },
      }
    })
    return { ok: true, data }
  }

  const isActive = Boolean(telemetry && telemetry.state !== 'idle')
  const bearing = telemetry?.bearing || {}
  const bearingDeg = bearing.estimated_bearing
  const compassData = bearing.scan_history?.slice(-1)[0]?.compass_data || []
  const bearingLock = telemetry?.bearing_lock || {}
  const lockActive = bearingLock.active === true

  return {
    telemetry,
    targetMac,
    targetChannel,
    targetType,
    antennaMode,
    audioOn,
    errors,
    bearingAngle,
    rssiHistory: rssiHistoryRef.current,
    isActive,
    bearing,
    bearingDeg,
    compassData,
    bearingLock,
    lockActive,
    setMac,
    setChannel,
    setTargetType,
    setAntennaMode,
    setAudioOn,
    startHunt,
    stopHunt,
    startBearingScan,
    feedBearingSample,
    stopBearingScan,
    startBearingLock,
    stopBearingLock,
  }
}
