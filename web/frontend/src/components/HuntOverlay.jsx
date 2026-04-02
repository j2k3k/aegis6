import { useState, useEffect, useRef } from 'react'
import { IconMusicNote, IconMusicOff } from './Icons'
import { useDeviceStore } from '../stores/deviceStore'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'
import { HUNT_MAC_REGEX, useHuntController } from '../hooks/useHuntController'

const STATE_LABELS = { idle: 'Idle', acquiring: 'Acquiring...', tracking: 'Tracking', converging: 'CONVERGING', lost: 'Signal Lost' }
const STATE_COLORS = { idle: 'var(--aegis-muted)', acquiring: 'var(--aegis-accent)', tracking: 'var(--aegis-info)', converging: 'var(--aegis-success)', lost: 'var(--aegis-danger)' }
const TREND_ARROWS = { warmer: '▲', colder: '▼', stable: '●' }
const TREND_COLORS = { warmer: 'var(--aegis-success)', colder: 'var(--aegis-danger)', stable: 'var(--aegis-warning)' }
const ZONE_LABELS = { very_close: 'VERY CLOSE', close: 'CLOSE', medium: 'MEDIUM', far: 'FAR', very_far: 'VERY FAR' }
const ZONE_COLORS = { very_close: 'var(--aegis-success)', close: '#22d3ee', medium: 'var(--aegis-warning)', far: '#f97316', very_far: 'var(--aegis-danger)' }
const ZONE_RINGS = { very_close: 20, close: 40, medium: 60, far: 80, very_far: 95 }

export function HuntOverlay({ onClose, initialMac }) {
  const [brief, setBrief] = useState(null)
  const [briefLoading, setBriefLoading] = useState(false)
  const geigerRef = useRef(null)
  const audioCtxRef = useRef(null)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const {
    telemetry,
    targetMac,
    targetChannel,
    targetType,
    antennaMode,
    audioOn,
    bearingAngle,
    rssiHistory,
    isActive,
    bearingDeg,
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
  } = useHuntController({ initialMac, historyLimit: 100 })

  // Geiger-counter audio: tick rate proportional to signal strength
  useEffect(() => {
    if (!audioOn || !telemetry || telemetry.state === 'idle') {
      if (geigerRef.current) { clearInterval(geigerRef.current); geigerRef.current = null }
      return
    }
    const rssi = telemetry?.filtered_rssi ?? -100
    const clamped = Math.max(-100, Math.min(-20, rssi))
    const interval = 2000 - ((clamped + 100) / 80) * 1950
    if (geigerRef.current) clearInterval(geigerRef.current)
    geigerRef.current = setInterval(() => {
      try {
        if (!audioCtxRef.current || audioCtxRef.current.state === 'closed') {
          audioCtxRef.current = new (window.AudioContext || window.webkitAudioContext)()
        }
        const ctx = audioCtxRef.current
        if (ctx.state === 'suspended') ctx.resume()
        const osc = ctx.createOscillator()
        const gain = ctx.createGain()
        osc.connect(gain)
        gain.connect(ctx.destination)
        osc.type = 'square'
        osc.frequency.setValueAtTime(1200 + Math.random() * 400, ctx.currentTime)
        gain.gain.setValueAtTime(0.04, ctx.currentTime)
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.03)
        osc.start(ctx.currentTime)
        osc.stop(ctx.currentTime + 0.03)
      } catch {}
    }, interval)
    return () => {
      if (geigerRef.current) { clearInterval(geigerRef.current); geigerRef.current = null }
    }
  }, [audioOn, telemetry?.filtered_rssi, telemetry?.state])

  // Cleanup audio context on unmount
  useEffect(() => {
    return () => {
      try { audioCtxRef.current?.close() } catch {}
    }
  }, [])

  // Escape to close
  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  const isValidMac = (mac) => HUNT_MAC_REGEX.test(mac.trim())

  const handleStartHunt = async () => {
    const result = await startHunt()
    if (!result.ok) {
      showToast(result.message, result.kind === 'validation' ? 'warning' : 'error')
      return
    }
    showToast('Hunt started')
  }

  const handleStopHunt = async () => {
    const result = await stopHunt()
    if (result.ok) showToast('Hunt stopped')
    else showToast(result.message, 'error')
  }

  const handleStartBearing = async () => {
    const result = await startBearingScan()
    if (!result.ok) showToast(result.message, 'error')
  }

  const handleFeedBearing = async () => {
    const result = await feedBearingSample()
    if (!result.ok) showToast(result.message, 'error')
  }

  const handleStopBearing = async () => {
    const result = await stopBearingScan()
    if (!result.ok) showToast(result.message, 'error')
  }

  const handleStartBearingLock = async () => {
    const result = await startBearingLock()
    if (!result.ok) showToast(result.message, 'error')
  }

  const handleStopBearingLock = async () => {
    const result = await stopBearingLock()
    if (!result.ok) showToast(result.message, 'error')
  }

  const getBrief = async () => {
    setBriefLoading(true)
    const data = await apiFetch('/api/agent/hunt/brief', { method: 'POST' }, {
      retries: 1,
      timeout: 30000,
      allowHttpError: true,
    })
    if (data?.brief) setBrief({ text: data.brief, ts: Date.now() })
    else if (data?.error) setBrief({ text: `Error: ${data.error}`, ts: Date.now() })
    else setBrief({ text: 'Brief unavailable — is the agent running?', ts: Date.now() })
    setBriefLoading(false)
  }

  const rssiPercent = telemetry ? Math.max(0, Math.min(100, ((telemetry.filtered_rssi + 100) / 80) * 100)) : 0

  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 9999,
      background: 'var(--aegis-bg)', display: 'flex', flexDirection: 'column',
    }}>
      {/* Header bar */}
      <div className="flex items-center justify-between px-4 py-2 border-b"
           style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
        <div className="flex items-center gap-3">
          <span className="text-lg font-bold" style={{ color: 'var(--aegis-accent)' }}>⊕ HUNT MODE</span>
          {isActive && (
            <span className="px-2 py-0.5 rounded text-xs font-bold"
                  style={{ background: STATE_COLORS[telemetry.state], color: '#fff' }}>
              {STATE_LABELS[telemetry.state] || telemetry.state}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {isActive && (
            <button onClick={handleStopHunt} className="px-4 py-1.5 rounded text-xs font-bold"
                    style={{ background: 'var(--aegis-danger)', color: '#fff' }}>
              Stop Hunt
            </button>
          )}
          <button onClick={onClose} className="px-3 py-1.5 rounded text-xs font-medium"
                  style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
            Close (Esc)
          </button>
        </div>
      </div>

      {!isActive ? (
        /* ── Setup Form ─────────────────────────────────────────── */
        <div className="flex-1 flex items-center justify-center">
          <div className="w-full max-w-md p-6 rounded-lg" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
            <h2 className="text-base font-bold mb-4" style={{ color: 'var(--aegis-text)' }}>Configure Hunt Target</h2>

            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>Target MAC</label>
                <input type="text" value={targetMac} onChange={e => setMac(e.target.value)}
                       placeholder="aa:bb:cc:dd:ee:ff"
                       className="w-full px-3 py-2 rounded border text-sm font-mono outline-none"
                       style={{
                         background: 'var(--aegis-bg)',
                         borderColor: targetMac.trim() && !isValidMac(targetMac) ? 'var(--aegis-danger)' : 'var(--aegis-border)',
                         color: 'var(--aegis-text)',
                       }} />
              </div>

              <div className="flex gap-3">
                <div className="flex-1">
                  <label className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>Channel (optional)</label>
                  <input type="text" value={targetChannel} onChange={e => setChannel(e.target.value)}
                         placeholder="1-233"
                         className="w-full px-3 py-2 rounded border text-sm outline-none"
                         style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
                </div>
                <div>
                  <label className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>Type</label>
                  <div className="flex rounded border overflow-hidden" style={{ borderColor: 'var(--aegis-border)' }}>
                    {['WIFI', 'BLE'].map(t => (
                      <button key={t} onClick={() => setTargetType(t)}
                              className="px-3 py-2 text-xs font-medium"
                              style={{
                                background: targetType === t ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                                color: targetType === t ? '#fff' : 'var(--aegis-muted)',
                              }}>{t}</button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="flex gap-3">
                <div>
                  <label className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>Antenna</label>
                  <div className="flex rounded border overflow-hidden" style={{ borderColor: 'var(--aegis-border)' }}>
                    {['omni', 'directional'].map(m => (
                      <button key={m} onClick={() => setAntennaMode(m)}
                              className="px-3 py-2 text-xs font-medium capitalize"
                              style={{
                                background: antennaMode === m ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                                color: antennaMode === m ? '#fff' : 'var(--aegis-muted)',
                              }}>{m}</button>
                    ))}
                  </div>
                </div>
                <div className="flex items-end">
                  <button onClick={() => setAudioOn(!audioOn)}
                          className="px-3 py-2 rounded border text-xs font-medium flex items-center gap-1"
                          style={{
                            background: audioOn ? 'var(--aegis-success)' : 'var(--aegis-bg)',
                            borderColor: audioOn ? 'var(--aegis-success)' : 'var(--aegis-border)',
                            color: audioOn ? '#fff' : 'var(--aegis-muted)',
                          }}>
                    {audioOn ? <IconMusicNote size={14} /> : <IconMusicOff size={14} />}
                    {audioOn ? 'Audio ON' : 'Audio OFF'}
                  </button>
                </div>
              </div>

              <button onClick={handleStartHunt}
                      className="w-full py-2.5 rounded text-sm font-bold mt-2"
                      style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
                Start Hunt
              </button>
            </div>
          </div>
        </div>
      ) : (
        /* ── Active Hunt Dashboard ─────────────────────────────── */
        <div className="flex-1 flex p-4 gap-4 min-h-0">
          {/* Left: Radar */}
          <div className="flex-1 flex flex-col items-center justify-center">
            <svg viewBox="0 0 300 300" className="w-full h-full" style={{ maxWidth: '500px', maxHeight: '500px' }}>
              {/* Background rings */}
              {[140, 112, 84, 56, 28].map(r => (
                <circle key={r} cx="150" cy="150" r={r} fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" strokeDasharray="3,3" />
              ))}
              {/* Zone labels */}
              <text x="150" y="18" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">VERY FAR</text>
              <text x="150" y="44" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">FAR</text>
              <text x="150" y="72" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">MEDIUM</text>
              <text x="150" y="100" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">CLOSE</text>

              {/* Active zone pulse */}
              {telemetry.zone && (
                <circle cx="150" cy="150" r={(ZONE_RINGS[telemetry.zone] || 95) * 1.4}
                        fill={ZONE_COLORS[telemetry.zone]} fillOpacity="0.12"
                        stroke={ZONE_COLORS[telemetry.zone]} strokeWidth="2">
                  <animate attributeName="r"
                           values={`${(ZONE_RINGS[telemetry.zone] || 95) * 1.4};${(ZONE_RINGS[telemetry.zone] || 95) * 1.4 + 8};${(ZONE_RINGS[telemetry.zone] || 95) * 1.4}`}
                           dur={telemetry.state === 'converging' ? '0.5s' : '2s'} repeatCount="indefinite" />
                </circle>
              )}

              {/* Bearing arrow */}
              {bearingDeg != null && (
                <>
                  <defs>
                    <marker id="hunt-arrow" markerWidth="10" markerHeight="7" refX="10" refY="3.5" orient="auto">
                      <polygon points="0 0, 10 3.5, 0 7" fill="var(--aegis-accent)" />
                    </marker>
                    <marker id="lock-arrow" markerWidth="10" markerHeight="7" refX="10" refY="3.5" orient="auto">
                      <polygon points="0 0, 10 3.5, 0 7" fill="var(--aegis-success)" />
                    </marker>
                  </defs>
                  <line x1="150" y1="150"
                        x2={150 + 120 * Math.sin(bearingDeg * Math.PI / 180)}
                        y2={150 - 120 * Math.cos(bearingDeg * Math.PI / 180)}
                        stroke="var(--aegis-accent)" strokeWidth="2.5" markerEnd="url(#hunt-arrow)" />
                </>
              )}
              {/* Locked bearing arrow (green, dashed) */}
              {lockActive && bearingLock.bearing_deg != null && (
                <line x1="150" y1="150"
                      x2={150 + 130 * Math.sin(bearingLock.bearing_deg * Math.PI / 180)}
                      y2={150 - 130 * Math.cos(bearingLock.bearing_deg * Math.PI / 180)}
                      stroke="var(--aegis-success)" strokeWidth="2" strokeDasharray="6,3"
                      markerEnd="url(#lock-arrow)" opacity="0.8" />
              )}

              {/* Center */}
              <circle cx="150" cy="150" r="6" fill="var(--aegis-accent)" />
              <circle cx="150" cy="150" r="9" fill="none" stroke="var(--aegis-accent)" strokeWidth="1" opacity="0.4" />

              {/* RSSI */}
              <text x="150" y="180" textAnchor="middle" fill="var(--aegis-text)" fontSize="28" fontFamily="monospace" fontWeight="bold">
                {telemetry.filtered_rssi}
              </text>
              <text x="150" y="195" textAnchor="middle" fill="var(--aegis-muted)" fontSize="10">dBm</text>

              {/* Trend */}
              {telemetry.trend && (
                <text x="150" y="220" textAnchor="middle" fill={TREND_COLORS[telemetry.trend]} fontSize="16" fontWeight="bold">
                  {TREND_ARROWS[telemetry.trend]} {telemetry.trend.toUpperCase()}
                </text>
              )}

              {/* Zone */}
              {telemetry.zone && (
                <text x="150" y="245" textAnchor="middle" fill={ZONE_COLORS[telemetry.zone]} fontSize="14" fontWeight="bold">
                  {ZONE_LABELS[telemetry.zone]}
                </text>
              )}
            </svg>
          </div>

          {/* Right: Info panel */}
          <div className="w-72 flex flex-col gap-3 shrink-0">
            {/* Target info */}
            <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
              <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>TARGET</div>
              <div className="font-mono text-sm font-bold" style={{ color: 'var(--aegis-accent)' }}>{telemetry.target?.mac}</div>
              {telemetry.target?.ssid && <div className="text-xs mt-0.5">{telemetry.target.ssid}</div>}
              <div className="flex gap-3 mt-1 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                {telemetry.target?.channel > 0 && <span>Ch {telemetry.target.channel}</span>}
                <span>{telemetry.antenna_mode}</span>
              </div>
            </div>

            {/* Stats */}
            <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
              <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>TELEMETRY</div>
              <div className="grid grid-cols-2 gap-2 text-[10px]">
                {[
                  ['Duration', `${telemetry.duration_sec}s`],
                  ['Samples', telemetry.samples_total],
                  ['Rate', `${telemetry.sample_rate}/s`],
                  ['Peak', `${telemetry.peak_rssi} dBm`],
                  ['Raw RSSI', telemetry.raw_rssi],
                  ['Velocity', `${telemetry.rssi_velocity > 0 ? '+' : ''}${telemetry.rssi_velocity} dB/s`],
                ].map(([label, val]) => (
                  <div key={label}>
                    <div style={{ color: 'var(--aegis-muted)' }}>{label}</div>
                    <div className="font-medium" style={{ color: 'var(--aegis-text)' }}>{val}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* RSSI bar */}
            <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
              <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>SIGNAL STRENGTH</div>
              <div className="rounded overflow-hidden" style={{ background: 'var(--aegis-bg)', height: '16px' }}>
                <div style={{
                  width: `${rssiPercent}%`, height: '100%',
                  background: 'linear-gradient(90deg, var(--aegis-danger), var(--aegis-warning), var(--aegis-success))',
                  transition: 'width 0.3s ease',
                }} />
              </div>
            </div>

            {/* Sparkline */}
            {rssiHistory.length > 1 && (
              <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
                <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>RSSI HISTORY</div>
                <svg width="100%" height="50" viewBox={`0 0 ${rssiHistory.length - 1} 50`} preserveAspectRatio="none">
                  <polyline fill="none" stroke="var(--aegis-accent)" strokeWidth="1.5"
                    points={rssiHistory.map((v, i) => {
                      const y = 50 - ((v + 100) / 80) * 50
                      return `${i},${Math.max(0, Math.min(50, y))}`
                    }).join(' ')} />
                </svg>
              </div>
            )}

            {/* Bearing controls */}
            <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
              <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>BEARING SCAN</div>
              {telemetry.bearing?.scanning ? (
                <div className="space-y-2">
                  <div className="text-xs" style={{ color: 'var(--aegis-warning)' }}>
                    Scanning... rotate to {bearingAngle}°
                  </div>
                  <div className="flex gap-2">
                    <button onClick={handleFeedBearing} className="px-3 py-1 rounded text-xs font-medium"
                            style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
                      Mark {bearingAngle}°
                    </button>
                    <button onClick={handleStopBearing} className="px-3 py-1 rounded text-xs font-medium"
                            style={{ background: 'var(--aegis-warning)', color: '#fff' }}>
                      Done
                    </button>
                  </div>
                </div>
              ) : (
                <button onClick={handleStartBearing} className="px-3 py-1 rounded text-xs font-medium"
                        style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)', color: 'var(--aegis-accent)' }}>
                  Start 360° Scan
                </button>
              )}
              {bearingDeg != null && (
                <div className="mt-2 text-xs font-bold" style={{ color: 'var(--aegis-accent)' }}>
                  Estimated bearing: {Math.round(bearingDeg)}°
                </div>
              )}
            </div>

            {/* Bearing Lock */}
            {(bearingDeg != null || lockActive) && (
              <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
                <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>BEARING LOCK</div>
                {lockActive ? (
                  <div className="space-y-2">
                    {/* Locked bearing compass mini */}
                    <div className="flex items-center gap-3">
                      <svg viewBox="0 0 60 60" width="60" height="60">
                        <circle cx="30" cy="30" r="28" fill="none" stroke="var(--aegis-border)" strokeWidth="1" />
                        {[0, 90, 180, 270].map(d => (
                          <text key={d}
                                x={30 + 22 * Math.sin(d * Math.PI / 180)}
                                y={30 - 22 * Math.cos(d * Math.PI / 180) + 3}
                                textAnchor="middle" fill="var(--aegis-muted)" fontSize="7">
                            {['N','E','S','W'][d / 90]}
                          </text>
                        ))}
                        <line x1="30" y1="30"
                              x2={30 + 20 * Math.sin((bearingLock.bearing_deg || 0) * Math.PI / 180)}
                              y2={30 - 20 * Math.cos((bearingLock.bearing_deg || 0) * Math.PI / 180)}
                              stroke="var(--aegis-accent)" strokeWidth="2.5" strokeLinecap="round" />
                        <circle cx="30" cy="30" r="3" fill="var(--aegis-accent)" />
                      </svg>
                      <div>
                        <div className="text-sm font-bold font-mono" style={{ color: 'var(--aegis-accent)' }}>
                          {Math.round(bearingLock.bearing_deg || 0)}°
                        </div>
                        <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                          {Math.round((bearingLock.confidence || 0) * 100)}% conf
                        </div>
                      </div>
                    </div>

                    {/* Guidance */}
                    <div className="rounded px-2 py-1.5" style={{
                      background: bearingLock.guidance === 'hold' || bearingLock.guidance === 'closing'
                        ? 'rgba(34,197,94,0.15)'
                        : bearingLock.guidance === 'sweep'
                          ? 'rgba(245,158,11,0.15)'
                          : 'rgba(239,68,68,0.15)',
                    }}>
                      <div className="text-xs font-bold" style={{
                        color: bearingLock.guidance === 'hold' || bearingLock.guidance === 'closing'
                          ? 'var(--aegis-success)'
                          : bearingLock.guidance === 'sweep'
                            ? 'var(--aegis-warning)'
                            : 'var(--aegis-danger)',
                      }}>
                        {bearingLock.guidance === 'hold' && 'HOLD COURSE — signal stable/improving'}
                        {bearingLock.guidance === 'closing' && 'CLOSING IN — signal strengthening'}
                        {bearingLock.guidance === 'sweep' && 'SWEEP — signal weakening, adjust heading'}
                        {bearingLock.guidance === 'reverse' && 'REVERSE — signal dropping, wrong direction'}
                        {!bearingLock.guidance && 'Acquiring...'}
                      </div>
                    </div>

                    {/* Delta RSSI */}
                    <div className="flex gap-3 text-[10px]">
                      <div>
                        <div style={{ color: 'var(--aegis-muted)' }}>Lock RSSI</div>
                        <div className="font-mono font-medium" style={{ color: 'var(--aegis-text)' }}>
                          {bearingLock.initial_rssi} dBm
                        </div>
                      </div>
                      <div>
                        <div style={{ color: 'var(--aegis-muted)' }}>Current</div>
                        <div className="font-mono font-medium" style={{ color: 'var(--aegis-text)' }}>
                          {bearingLock.current_rssi} dBm
                        </div>
                      </div>
                      <div>
                        <div style={{ color: 'var(--aegis-muted)' }}>Delta</div>
                        <div className="font-mono font-medium" style={{
                          color: (bearingLock.delta_rssi || 0) >= 0 ? 'var(--aegis-success)' : 'var(--aegis-danger)',
                        }}>
                          {(bearingLock.delta_rssi || 0) >= 0 ? '+' : ''}{bearingLock.delta_rssi || 0} dB
                        </div>
                      </div>
                    </div>

                    <button onClick={handleStopBearingLock} className="w-full px-3 py-1 rounded text-xs font-medium"
                            style={{ background: 'var(--aegis-danger)', color: '#fff' }}>
                      Release Lock
                    </button>
                  </div>
                ) : (
                  <button onClick={handleStartBearingLock} className="px-3 py-1 rounded text-xs font-medium"
                          style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)', color: 'var(--aegis-accent)' }}>
                    Lock Bearing ({Math.round(bearingDeg)}°)
                  </button>
                )}
              </div>
            )}

            {/* AI Advisor */}
            <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
              <div className="flex items-center justify-between mb-2">
                <div className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>AI ADVISOR</div>
                <button onClick={getBrief} disabled={briefLoading}
                        className="px-2.5 py-1 rounded text-[10px] font-bold"
                        style={{ background: 'var(--aegis-accent)', color: '#fff', opacity: briefLoading ? 0.6 : 1 }}>
                  {briefLoading ? 'Analyzing...' : 'Get Brief'}
                </button>
              </div>
              {brief && (
                <div className="text-xs leading-relaxed" style={{ color: 'var(--aegis-text)', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                  {brief.text}
                  <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
                    {new Date(brief.ts).toLocaleTimeString()}
                  </div>
                </div>
              )}
              {!brief && !briefLoading && (
                <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                  Get tactical intel on the target
                </div>
              )}
            </div>

            {/* View device button */}
            {telemetry.target?.mac && (
              <button onClick={() => { selectDevice(telemetry.target.mac); onClose() }}
                      className="px-3 py-2 rounded text-xs font-medium w-full"
                      style={{ background: 'var(--aegis-bg3)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
                View Device Detail
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
