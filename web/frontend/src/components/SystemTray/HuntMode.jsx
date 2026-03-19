import { useState, useEffect, useRef } from 'react'

const TREND_ARROWS = { warmer: '▲', colder: '▼', stable: '●' }
const TREND_COLORS = { warmer: 'var(--aegis-success)', colder: 'var(--aegis-danger)', stable: 'var(--aegis-warning)' }
const ZONE_LABELS = { very_close: 'VERY CLOSE', close: 'CLOSE', medium: 'MEDIUM', far: 'FAR', very_far: 'VERY FAR' }
const ZONE_COLORS = { very_close: 'var(--aegis-success)', close: '#22d3ee', medium: 'var(--aegis-warning)', far: '#f97316', very_far: 'var(--aegis-danger)' }
const STATE_LABELS = { idle: 'Idle', acquiring: 'Acquiring...', tracking: 'Tracking', converging: 'CONVERGING', lost: 'Signal Lost' }
const MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/

// Radar ring radii for each zone (inner = closer)
const ZONE_RINGS = { very_close: 20, close: 40, medium: 60, far: 80, very_far: 95 }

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
      } catch {}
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
    const res = await fetch('/api/hunt/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mac: targetMac.trim().toLowerCase(), channel: parseInt(targetChannel) || 0,
        device_type: targetType, audio: audioOn, antenna_mode: antennaMode,
      }),
    })
    const data = await res.json()
    if (data.error) setErrors({ api: data.error })
  }

  const stopHunt = async () => {
    await fetch('/api/hunt/stop', { method: 'POST' })
    rssiHistory.current = []
  }

  const startBearingScan = async () => {
    setBearingAngle(0)
    await fetch('/api/hunt/bearing/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ antenna_mode: antennaMode }),
    })
  }

  const feedBearingSample = async () => {
    await fetch('/api/hunt/bearing/sample', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ angle: bearingAngle }),
    })
    setBearingAngle((bearingAngle + 15) % 360)
  }

  const stopBearingScan = async () => {
    await fetch('/api/hunt/bearing/stop', { method: 'POST' })
  }

  const setMac = (v) => { setTargetMac(v); setErrors(e => ({ ...e, mac: undefined, api: undefined })) }
  const setCh = (v) => { setTargetChannel(v); setErrors(e => ({ ...e, channel: undefined })) }

  const isActive = telemetry && telemetry.state !== 'idle'
  const rssiPercent = telemetry ? Math.max(0, Math.min(100, ((telemetry.filtered_rssi + 100) / 80) * 100)) : 0
  const inputBorder = (field) => errors[field] ? '1px solid var(--aegis-danger)' : '1px solid var(--aegis-border)'

  if (!isActive) {
    return (
      <div className="p-3 text-xs">
        <div className="text-sm font-semibold mb-1" style={{ color: 'var(--aegis-text)' }}>
          Hunt Mode — RF Device Homing
        </div>
        <div className="text-[10px] mb-3" style={{ color: 'var(--aegis-muted)' }}>
          Lock onto a target and physically locate it using RSSI gradient tracking with audio feedback.
        </div>

        {errors.api && (
          <div className="px-2 py-1 rounded mb-2 text-[10px]" style={{ background: 'var(--aegis-danger)', color: '#fff' }}>{errors.api}</div>
        )}

        <div className="flex gap-2 mb-1">
          <input value={targetMac} onChange={e => setMac(e.target.value)} placeholder="Target MAC (aa:bb:cc:dd:ee:ff)"
                 className="flex-1 px-2 py-1.5 rounded text-xs" style={{ background: 'var(--aegis-bg)', border: inputBorder('mac'), color: 'var(--aegis-text)' }} />
          <input value={targetChannel} onChange={e => setCh(e.target.value)} placeholder="Ch"
                 className="w-14 px-2 py-1.5 rounded text-xs" style={{ background: 'var(--aegis-bg)', border: inputBorder('channel'), color: 'var(--aegis-text)' }} />
        </div>
        <div className="mb-2" style={{ minHeight: '14px' }}>
          {errors.mac && <span className="text-[10px]" style={{ color: 'var(--aegis-danger)' }}>{errors.mac}</span>}
          {errors.channel && <span className="text-[10px] ml-2" style={{ color: 'var(--aegis-danger)' }}>{errors.channel}</span>}
        </div>

        <div className="flex items-center gap-2 mb-2">
          <select value={targetType} onChange={e => setTargetType(e.target.value)} className="px-2 py-1 rounded text-xs"
                  style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
            <option value="WIFI">WiFi</option>
            <option value="BLE">BLE</option>
          </select>
          <select value={antennaMode} onChange={e => setAntennaMode(e.target.value)} className="px-2 py-1 rounded text-xs"
                  style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
            <option value="omni">Omni (stock)</option>
            <option value="directional">Directional (panel/yagi)</option>
          </select>
          <label className="flex items-center gap-1" style={{ color: 'var(--aegis-muted)' }}>
            <input type="checkbox" checked={audioOn} onChange={e => setAudioOn(e.target.checked)} /> Audio
          </label>
          <div className="flex-1" />
          <button onClick={startHunt} className="px-4 py-1.5 rounded text-xs font-bold"
                  style={{ background: 'var(--aegis-accent)', color: '#fff' }}>Start Hunt</button>
        </div>

        {/* Antenna guidance */}
        <div className="px-2 py-1.5 rounded text-[10px] leading-relaxed" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          {antennaMode === 'directional' ? (
            <>
              <span style={{ color: 'var(--aegis-accent)' }}>Directional antenna selected.</span> Rotate the antenna slowly 360° during a bearing scan — peak RSSI = target direction (±15-30°). Walk that direction, then scan again to triangulate.
            </>
          ) : (
            <>
              <span style={{ color: 'var(--aegis-warning)' }}>Omnidirectional antenna.</span> Walk toward stronger signal. For bearing estimation: face different directions — your body blocks ~3dB at 2.4GHz. Lowest RSSI = target is behind you. For precision, swap to a directional antenna (e.g. Alfa APA-M25-6E) on the RP-SMA connector.
            </>
          )}
        </div>
      </div>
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

      {/* Main display: Radar + Compass side by side — fills available height */}
      <div className="flex gap-3 mb-2 flex-1 min-h-0">
        {/* Radar proximity display */}
        <div className="flex-1 flex items-center justify-center" style={{ minWidth: '140px' }}>
          <svg viewBox="0 0 200 200" className="w-full h-full" style={{ maxWidth: '400px' }}>
            {/* Background rings */}
            {[95, 80, 60, 40, 20].map((r, i) => (
              <circle key={r} cx="100" cy="100" r={r} fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" strokeDasharray="2,2" />
            ))}
            {/* Zone labels */}
            <text x="100" y="12" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">VERY FAR</text>
            <text x="100" y="28" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">FAR</text>
            <text x="100" y="48" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">MEDIUM</text>
            <text x="100" y="68" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">CLOSE</text>

            {/* Active zone highlight pulse */}
            <circle cx="100" cy="100" r={ZONE_RINGS[telemetry.zone] || 95}
                    fill={ZONE_COLORS[telemetry.zone]} fillOpacity="0.15"
                    stroke={ZONE_COLORS[telemetry.zone]} strokeWidth="2">
              <animate attributeName="r" values={`${ZONE_RINGS[telemetry.zone]};${ZONE_RINGS[telemetry.zone] + 5};${ZONE_RINGS[telemetry.zone]}`}
                       dur={telemetry.state === 'converging' ? '0.5s' : '2s'} repeatCount="indefinite" />
              <animate attributeName="fillOpacity" values="0.15;0.05;0.15" dur="2s" repeatCount="indefinite" />
            </circle>

            {/* Bearing arrow (if we have one) */}
            {bearingDeg != null && (
              <line x1="100" y1="100"
                    x2={100 + 85 * Math.sin(bearingDeg * Math.PI / 180)}
                    y2={100 - 85 * Math.cos(bearingDeg * Math.PI / 180)}
                    stroke="var(--aegis-accent)" strokeWidth="2" markerEnd="url(#arrowhead)" />
            )}
            <defs>
              <marker id="arrowhead" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">
                <polygon points="0 0, 8 3, 0 6" fill="var(--aegis-accent)" />
              </marker>
            </defs>

            {/* Center dot (you are here) */}
            <circle cx="100" cy="100" r="4" fill="var(--aegis-accent)" />
            <circle cx="100" cy="100" r="6" fill="none" stroke="var(--aegis-accent)" strokeWidth="1" opacity="0.5" />

            {/* Big RSSI text in center */}
            <text x="100" y="125" textAnchor="middle" fill="var(--aegis-text)" fontSize="18" fontFamily="monospace" fontWeight="bold">
              {telemetry.filtered_rssi}
            </text>
            <text x="100" y="135" textAnchor="middle" fill="var(--aegis-muted)" fontSize="7">dBm</text>

            {/* Trend indicator */}
            <text x="100" y="155" textAnchor="middle" fill={TREND_COLORS[telemetry.trend]} fontSize="12" fontWeight="bold">
              {TREND_ARROWS[telemetry.trend]} {telemetry.trend.toUpperCase()}
            </text>

            {/* Zone label */}
            <text x="100" y="170" textAnchor="middle" fill={ZONE_COLORS[telemetry.zone]} fontSize="10" fontWeight="bold">
              {ZONE_LABELS[telemetry.zone]}
            </text>
          </svg>
        </div>

        {/* Right column: compass rose + sparkline */}
        <div className="flex-1 flex flex-col" style={{ minWidth: '140px' }}>
          {/* Compass rose (if bearing data exists) */}
          {compassData.length > 0 ? (
            <svg viewBox="0 0 160 160" className="w-full flex-1" style={{ maxWidth: '300px' }}>
              <circle cx="80" cy="80" r="70" fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" />
              {['N','E','S','W'].map((d, i) => (
                <text key={d} x={80 + 65 * Math.sin(i * Math.PI / 2)} y={80 - 65 * Math.cos(i * Math.PI / 2) + 3}
                      textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">{d}</text>
              ))}
              {/* Plot compass RSSI data as polar chart */}
              <polygon fill="var(--aegis-accent)" fillOpacity="0.2" stroke="var(--aegis-accent)" strokeWidth="1"
                       points={compassData.map(p => {
                         const r = Math.max(10, ((p.rssi + 100) / 80) * 60)
                         const rad = p.angle * Math.PI / 180
                         return `${80 + r * Math.sin(rad)},${80 - r * Math.cos(rad)}`
                       }).join(' ')} />
              {/* Bearing arrow */}
              {bearingDeg != null && (
                <>
                  <line x1="80" y1="80" x2={80 + 55 * Math.sin(bearingDeg * Math.PI / 180)}
                        y2={80 - 55 * Math.cos(bearingDeg * Math.PI / 180)}
                        stroke="var(--aegis-danger)" strokeWidth="2" />
                  <text x={80 + 60 * Math.sin(bearingDeg * Math.PI / 180)}
                        y={80 - 60 * Math.cos(bearingDeg * Math.PI / 180)}
                        textAnchor="middle" fill="var(--aegis-danger)" fontSize="8" fontWeight="bold">
                    {Math.round(bearingDeg)}°
                  </text>
                </>
              )}
            </svg>
          ) : (
            <div className="text-center py-3" style={{ color: 'var(--aegis-muted)' }}>
              <div className="text-[10px] mb-2">No bearing data yet</div>
              <button onClick={startBearingScan} className="px-3 py-1 rounded text-[10px] font-bold"
                      style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)', color: 'var(--aegis-accent)' }}>
                Start Bearing Scan
              </button>
            </div>
          )}

          {/* Bearing scan controls (if scanning) */}
          {bearing.scanning && (
            <div className="flex items-center gap-1 mt-1">
              <span className="text-[10px]" style={{ color: 'var(--aegis-warning)' }}>
                Scanning... rotate to {bearingAngle}°
              </span>
              <button onClick={feedBearingSample} className="px-2 py-0.5 rounded text-[10px]"
                      style={{ background: 'var(--aegis-accent)', color: '#fff' }}>Mark {bearingAngle}°</button>
              <button onClick={stopBearingScan} className="px-2 py-0.5 rounded text-[10px]"
                      style={{ background: 'var(--aegis-warning)', color: '#fff' }}>Done</button>
            </div>
          )}

          {/* Sparkline */}
          {rssiHistory.current.length > 1 && (
            <div style={{ height: '35px' }} className="mt-1">
              <svg width="100%" height="35" viewBox={`0 0 ${rssiHistory.current.length - 1} 35`} preserveAspectRatio="none">
                <polyline fill="none" stroke="var(--aegis-accent)" strokeWidth="1.5"
                  points={rssiHistory.current.map((v, i) => {
                    const y = 35 - ((v + 100) / 80) * 35
                    return `${i},${Math.max(0, Math.min(35, y))}`
                  }).join(' ')} />
              </svg>
            </div>
          )}
        </div>
      </div>

      {/* RSSI bar */}
      <div className="mb-1 rounded overflow-hidden" style={{ background: 'var(--aegis-bg)', height: '12px' }}>
        <div style={{
          width: `${rssiPercent}%`, height: '100%',
          background: 'linear-gradient(90deg, var(--aegis-danger), var(--aegis-warning), var(--aegis-success))',
          transition: 'width 0.3s ease',
        }} />
      </div>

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
