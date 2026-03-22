import { useState, useEffect, useRef } from 'react'
import { HuntSetup } from './HuntSetup'
import { RadarDisplay } from './RadarDisplay'

const STATE_LABELS = { idle: 'Idle', acquiring: 'Acquiring...', tracking: 'Tracking', converging: 'CONVERGING', lost: 'Signal Lost' }
const MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/

export function HuntMode() {
  const [telemetry, setTelemetry] = useState(null)
  const [targetMac, setTargetMac] = useState('')
  const [targetChannel, setTargetChannel] = useState('')
  const [targetType, setTargetType] = useState('WIFI')
  const [antennaMode, setAntennaMode] = useState('omni')
  const [audioOn, setAudioOn] = useState(true)
  const [errors, setErrors] = useState({})
  const [bearingAngle, setBearingAngle] = useState(0)
  const rssiHistory = useRef([])

  useEffect(() => {
    const es = new EventSource('/api/stream')
    const handler = (e) => {
      try {
        const data = JSON.parse(e.data)
        setTelemetry(data)
        if (data.filtered_rssi > -100) {
          rssiHistory.current = [...rssiHistory.current.slice(-59), data.filtered_rssi]
        }
      } catch (err) {
        console.warn('[HuntMode] parse hunt telemetry failed:', err.message)
      }
    }
    es.addEventListener('hunt_telemetry', handler)
    return () => { es.removeEventListener('hunt_telemetry', handler); es.close() }
  }, [])

  const validate = () => {
    const errs = {}
    if (!targetMac.trim()) errs.mac = 'MAC address is required'
    else if (!MAC_REGEX.test(targetMac.trim())) errs.mac = 'Invalid format — use aa:bb:cc:dd:ee:ff'
    if (targetType === 'WIFI' && targetChannel.trim()) {
      const ch = parseInt(targetChannel)
      if (isNaN(ch) || ch < 1 || ch > 233) errs.channel = 'Channel must be 1-233'
    }
    setErrors(errs)
    return Object.keys(errs).length === 0
  }

  const startHunt = async () => {
    if (!validate()) return
    try {
      const res = await fetch('/api/hunt/start', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mac: targetMac.trim().toLowerCase(), channel: parseInt(targetChannel) || 0,
          device_type: targetType, audio: audioOn, antenna_mode: antennaMode,
        }),
      })
      const data = await res.json()
      if (data.error) setErrors({ api: data.error })
    } catch (err) {
      console.error('[HuntMode] start hunt failed:', err.message)
      setErrors({ api: 'Failed to start hunt: ' + err.message })
    }
  }

  const stopHunt = async () => {
    try {
      await fetch('/api/hunt/stop', { method: 'POST' })
    } catch (err) {
      console.error('[HuntMode] stop hunt failed:', err.message)
    }
    rssiHistory.current = []
  }

  const startBearingScan = async () => {
    setBearingAngle(0)
    try {
      await fetch('/api/hunt/bearing/start', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ antenna_mode: antennaMode }),
      })
    } catch (err) {
      console.error('[HuntMode] start bearing scan failed:', err.message)
    }
  }

  const feedBearingSample = async () => {
    try {
      await fetch('/api/hunt/bearing/sample', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ angle: bearingAngle }),
      })
    } catch (err) {
      console.error('[HuntMode] feed bearing sample failed:', err.message)
    }
    setBearingAngle((bearingAngle + 15) % 360)
  }

  const stopBearingScan = async () => {
    try {
      await fetch('/api/hunt/bearing/stop', { method: 'POST' })
    } catch (err) {
      console.error('[HuntMode] stop bearing scan failed:', err.message)
    }
  }

  const setMac = (v) => { setTargetMac(v); setErrors(e => ({ ...e, mac: undefined, api: undefined })) }
  const setCh = (v) => { setTargetChannel(v); setErrors(e => ({ ...e, channel: undefined })) }

  const isActive = telemetry && telemetry.state !== 'idle'

  if (!isActive) {
    return (
      <HuntSetup
        targetMac={targetMac}
        setMac={setMac}
        targetChannel={targetChannel}
        setCh={setCh}
        targetType={targetType}
        setTargetType={setTargetType}
        antennaMode={antennaMode}
        setAntennaMode={setAntennaMode}
        audioOn={audioOn}
        setAudioOn={setAudioOn}
        errors={errors}
        onStartHunt={startHunt}
      />
    )
  }

  // ── Active Hunt Dashboard ──────────────────────────────────
  const bearing = telemetry.bearing || {}
  const bearingDeg = bearing.estimated_bearing
  const compassData = bearing.scan_history?.slice(-1)[0]?.compass_data || []

  return (
    <div className="p-3 text-xs flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center justify-between mb-2 shrink-0">
        <div className="flex items-center gap-2">
          <span className="text-sm font-bold" style={{ color: 'var(--aegis-text)' }}>HUNTING</span>
          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold" style={{
            background: telemetry.state === 'converging' ? 'var(--aegis-success)' : telemetry.state === 'lost' ? 'var(--aegis-danger)' : 'var(--aegis-accent)', color: '#fff',
          }}>{STATE_LABELS[telemetry.state] || telemetry.state}</span>
          <span className="text-[10px] px-1 rounded" style={{ border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
            {telemetry.antenna_mode === 'directional' ? 'Directional' : 'Omni'}
          </span>
        </div>
        <button onClick={stopHunt} className="px-3 py-1 rounded text-xs font-bold" style={{ background: 'var(--aegis-danger)', color: '#fff' }}>Stop</button>
      </div>

      {/* Target info */}
      <div className="mb-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        Target: <span style={{ color: 'var(--aegis-accent)' }}>{telemetry.target?.mac}</span>
        {telemetry.target?.channel > 0 && <span> | Ch {telemetry.target.channel}</span>}
        {telemetry.target?.ssid && <span> | {telemetry.target.ssid}</span>}
        <span> | {telemetry.duration_sec}s | {telemetry.samples_total} samples | {telemetry.sample_rate}/s</span>
      </div>

      {/* Radar display component */}
      <RadarDisplay
        telemetry={telemetry}
        bearingDeg={bearingDeg}
        compassData={compassData}
        startBearingScan={startBearingScan}
        feedBearingSample={feedBearingSample}
        stopBearingScan={stopBearingScan}
        bearingAngle={bearingAngle}
        rssiHistory={rssiHistory.current}
      />

      {/* Footer */}
      <div className="flex gap-3 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        <span>Peak: {telemetry.peak_rssi} dBm</span>
        <span>Raw: {telemetry.raw_rssi}</span>
        <span>Vel: {telemetry.rssi_velocity > 0 ? '+' : ''}{telemetry.rssi_velocity} dB/s</span>
        <span>Audio: {telemetry.audio_enabled ? `ON (${telemetry.audio_interval_ms}ms)` : 'OFF'}</span>
        {bearingDeg != null && <span style={{ color: 'var(--aegis-accent)' }}>Bearing: {Math.round(bearingDeg)}°</span>}
      </div>

      {/* Antenna tip */}
      {telemetry.antenna_guidance && (
        <div className="mt-1 text-[9px]" style={{ color: 'var(--aegis-muted)', opacity: 0.6 }}>
          {telemetry.antenna_guidance.tip}
        </div>
      )}
    </div>
  )
}
