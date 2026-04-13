import { useState, useCallback } from 'react'
import { useHuntStore } from '../../stores/huntStore'
import { useSystemStore } from '../../stores/systemStore'
import { apiFetch } from '../../hooks/useApi'
import { showToast } from '../ActionToast'

/**
 * Right-side info panel during active hunt: target, telemetry stats,
 * RSSI bar, sparkline with gridlines, bearing controls with compass, AI advisor, view device button.
 */
export function HuntInfoPanel({ telemetry, rssiHistory, bearingDeg, bearingLock, lockActive }) {
  const bearingAngle = useHuntStore(s => s.bearingAngle)
  const startBearingScan = useHuntStore(s => s.startBearingScan)
  const feedBearingSample = useHuntStore(s => s.feedBearingSample)
  const stopBearingScan = useHuntStore(s => s.stopBearingScan)
  const startBearingLock = useHuntStore(s => s.startBearingLock)
  const stopBearingLock = useHuntStore(s => s.stopBearingLock)
  const services = useSystemStore(s => s.services)
  const agentAvailable = services?.agent?.status === 'running' || services?.agent?.status === 'available'

  const [brief, setBrief] = useState(null)
  const [briefLoading, setBriefLoading] = useState(false)
  const [showAdvanced, setShowAdvanced] = useState(false)

  const rssiPercent = Math.max(0, Math.min(100, ((telemetry.filtered_rssi + 100) / 80) * 100))

  const handleAction = useCallback(async (fn, errorMsg) => {
    const result = await fn()
    if (!result.ok) showToast(result.message || errorMsg, 'error')
  }, [])

  const getBrief = async () => {
    setBriefLoading(true)
    const data = await apiFetch('/api/agent/hunt/brief', { method: 'POST' }, {
      retries: 1, timeout: 30000, allowHttpError: true,
    })
    if (data?.brief) setBrief({ text: data.brief, ts: Date.now() })
    else if (data?.error) setBrief({ text: `Error: ${data.error}`, ts: Date.now() })
    else setBrief({ text: 'Brief unavailable -- is the agent running?', ts: Date.now() })
    setBriefLoading(false)
  }

  return (
    <div className="w-72 flex flex-col gap-3 shrink-0 overflow-y-auto">
      {/* Target info */}
      <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
        <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>TARGET</div>
        <div className="font-mono text-sm font-bold" style={{ color: 'var(--aegis-accent)' }}>{telemetry.target?.mac}</div>
        {telemetry.target?.vendor && <div className="text-xs mt-0.5" style={{ color: 'var(--aegis-text)' }}>{telemetry.target.vendor}</div>}
        {telemetry.target?.ssid && <div className="text-xs mt-0.5">{telemetry.target.ssid}</div>}
        <div className="flex gap-3 mt-1 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
          {telemetry.target?.channel > 0 && <span>Ch {telemetry.target.channel}</span>}
          <span>{telemetry.antenna_mode}</span>
        </div>
      </div>

      {/* Signal strength bar — promoted above telemetry */}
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

      {/* Telemetry stats — core stats + expandable advanced */}
      <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
        <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>TELEMETRY</div>
        <div className="grid grid-cols-2 gap-2 text-[11px]">
          {[
            ['Duration', `${telemetry.duration_sec}s`],
            ['Samples', telemetry.samples_total],
            ['Peak', `${telemetry.peak_rssi} dBm`],
            ['Raw RSSI', telemetry.raw_rssi],
          ].map(([label, val]) => (
            <div key={label}>
              <div style={{ color: 'var(--aegis-muted)' }}>{label}</div>
              <div className="font-medium" style={{ color: 'var(--aegis-text)' }}>{val}</div>
            </div>
          ))}
        </div>
        <button onClick={() => setShowAdvanced(!showAdvanced)}
                className="text-[9px] mt-2 w-full text-left"
                style={{ color: 'var(--aegis-accent)' }}>
          {showAdvanced ? 'Hide' : 'Show'} advanced
        </button>
        {showAdvanced && (
          <div className="grid grid-cols-2 gap-2 text-[11px] mt-2 pt-2 border-t"
               style={{ borderColor: 'var(--aegis-border)' }}>
            <div>
              <div style={{ color: 'var(--aegis-muted)' }}>Rate</div>
              <div className="font-medium" style={{ color: 'var(--aegis-text)' }}>{telemetry.sample_rate}/s</div>
            </div>
            <div>
              <div style={{ color: 'var(--aegis-muted)' }}>Velocity</div>
              <div className="font-medium" style={{ color: 'var(--aegis-text)' }}>
                {telemetry.rssi_velocity > 0 ? '+' : ''}{telemetry.rssi_velocity} dB/s
              </div>
            </div>
          </div>
        )}
      </div>

      {/* RSSI sparkline with reference gridlines */}
      {rssiHistory.length > 1 && (
        <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>RSSI HISTORY</div>
          <RssiSparkline rssiHistory={rssiHistory} />
        </div>
      )}

      {/* Bearing scan with compass */}
      <BearingScanCard
        telemetry={telemetry}
        bearingAngle={bearingAngle}
        bearingDeg={bearingDeg}
        onStart={() => handleAction(startBearingScan, 'Bearing scan failed')}
        onFeed={() => handleAction(feedBearingSample, 'Bearing sample failed')}
        onStop={() => handleAction(stopBearingScan, 'Stop bearing failed')}
      />

      {/* Bearing lock */}
      {(bearingDeg != null || lockActive) && (
        <BearingLockCard
          bearingDeg={bearingDeg}
          bearingLock={bearingLock}
          lockActive={lockActive}
          onStartLock={() => handleAction(startBearingLock, 'Lock failed')}
          onStopLock={() => handleAction(stopBearingLock, 'Unlock failed')}
        />
      )}

      {/* AI Advisor */}
      <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
        <div className="flex items-center justify-between mb-2">
          <div className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>AI ADVISOR</div>
          <button onClick={getBrief} disabled={briefLoading || !agentAvailable}
                  className="px-2.5 py-1 rounded text-[10px] font-bold"
                  style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)', opacity: (briefLoading || !agentAvailable) ? 0.4 : 1, cursor: !agentAvailable ? 'not-allowed' : undefined }}>
            {briefLoading ? 'Analyzing...' : 'Get Brief'}
          </button>
        </div>
        {!agentAvailable && !brief && (
          <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
            Agent disabled in config — enable <span className="font-mono">agent.enabled</span> in YAML
          </div>
        )}
        {brief && (
          <div className="text-xs leading-relaxed" style={{ color: 'var(--aegis-text)', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
            {brief.text}
            <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
              {new Date(brief.ts).toLocaleTimeString()}
            </div>
          </div>
        )}
        {agentAvailable && !brief && !briefLoading && (
          <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
            Get tactical intel on the target
          </div>
        )}
      </div>

      {/* View device in Investigate — opens in new tab to preserve hunt lock */}
      {telemetry.target?.mac && (
        <button onClick={() => {
                  const mac = encodeURIComponent(telemetry.target.mac)
                  window.open(`${window.location.origin}?investigate=${mac}`, '_blank')
                }}
                className="px-3 py-2 rounded text-xs font-medium w-full"
                style={{ background: 'var(--aegis-bg3)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
          View Device Detail &#x2197;
        </button>
      )}
    </div>
  )
}


/**
 * RSSI sparkline with -40/-60/-80 dBm reference gridlines and min/max labels.
 */
function RssiSparkline({ rssiHistory }) {
  const VW = 200  // fixed viewBox width for stable text rendering
  const H = 60
  const LEFT_PAD = 28  // space for labels
  const PLOT_W = VW - LEFT_PAD
  const n = rssiHistory.length
  // Map RSSI -100...-20 to 0...H
  const mapY = (rssi) => H - ((rssi + 100) / 80) * H
  // Map data index to x coordinate in plot area
  const mapX = (i) => LEFT_PAD + (n > 1 ? (i / (n - 1)) * PLOT_W : PLOT_W / 2)

  const gridlines = [-40, -60, -80]

  return (
    <svg width="100%" height={H + 10} viewBox={`0 0 ${VW} ${H + 10}`} preserveAspectRatio="xMidYMid meet"
         style={{ overflow: 'visible' }}>
      {/* Reference gridlines */}
      {gridlines.map(rssi => {
        const y = mapY(rssi)
        return (
          <g key={rssi}>
            <line x1={LEFT_PAD} y1={y} x2={VW} y2={y} stroke="var(--aegis-border)" strokeWidth="0.5" strokeDasharray="2,2" />
            <text x={LEFT_PAD - 3} y={y + 3} textAnchor="end" fill="var(--aegis-muted)" fontSize="8">{rssi}</text>
          </g>
        )
      })}

      {/* Recent 5 seconds highlighted (last ~10 samples at 2Hz) */}
      {n > 10 && (
        <polyline fill="none" stroke="var(--aegis-accent)" strokeWidth="2" strokeOpacity="0.3"
          points={rssiHistory.slice(-10).map((v, i) => {
            const idx = n - 10 + i
            return `${mapX(idx)},${Math.max(0, Math.min(H, mapY(v)))}`
          }).join(' ')} />
      )}

      {/* Main line */}
      <polyline fill="none" stroke="var(--aegis-accent)" strokeWidth="1.5"
        points={rssiHistory.map((v, i) => {
          return `${mapX(i)},${Math.max(0, Math.min(H, mapY(v)))}`
        }).join(' ')} />
    </svg>
  )
}


/**
 * Bearing scan card with visual compass showing progress.
 */
function BearingScanCard({ telemetry, bearingAngle, bearingDeg, onStart, onFeed, onStop }) {
  const scanning = telemetry.bearing?.scanning
  const sampleCount = telemetry.bearing?.sample_count || 0
  const totalSamples = 24 // 360° / 15° steps

  return (
    <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
      <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>BEARING SCAN</div>
      {scanning ? (
        <div className="space-y-2">
          {/* Compass progress */}
          <div className="flex items-center gap-3">
            <svg viewBox="0 0 70 70" width="70" height="70">
              <circle cx="35" cy="35" r="30" fill="none" stroke="var(--aegis-border)" strokeWidth="1" />
              {/* Completed wedges */}
              {Array.from({ length: sampleCount }, (_, i) => {
                const angle = i * 15
                const rad = (angle - 90) * Math.PI / 180
                return (
                  <line key={i} x1="35" y1="35"
                        x2={35 + 28 * Math.cos(rad)} y2={35 + 28 * Math.sin(rad)}
                        stroke="var(--aegis-success)" strokeWidth="2.5" strokeLinecap="round" opacity="0.7" />
                )
              })}
              {/* Current angle indicator */}
              {(() => {
                const rad = (bearingAngle - 90) * Math.PI / 180
                return (
                  <line x1="35" y1="35"
                        x2={35 + 28 * Math.cos(rad)} y2={35 + 28 * Math.sin(rad)}
                        stroke="var(--aegis-accent)" strokeWidth="3" strokeLinecap="round" />
                )
              })()}
              <circle cx="35" cy="35" r="3" fill="var(--aegis-accent)" />
              {/* Cardinal labels */}
              {[0, 90, 180, 270].map(d => (
                <text key={d}
                      x={35 + 24 * Math.sin(d * Math.PI / 180)}
                      y={35 - 24 * Math.cos(d * Math.PI / 180) + 3}
                      textAnchor="middle" fill="var(--aegis-muted)" fontSize="7">
                  {['N','E','S','W'][d / 90]}
                </text>
              ))}
            </svg>
            <div className="flex-1">
              <div className="text-xs font-bold" style={{ color: 'var(--aegis-warning)' }}>
                Rotate to {bearingAngle}&deg;
              </div>
              <div className="text-[10px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>
                {sampleCount}/{totalSamples} samples ({sampleCount * 15}&deg;)
              </div>
              <div className="mt-1 rounded overflow-hidden" style={{ background: 'var(--aegis-bg)', height: '4px' }}>
                <div style={{ width: `${(sampleCount / totalSamples) * 100}%`, height: '100%', background: 'var(--aegis-success)', transition: 'width 0.2s' }} />
              </div>
            </div>
          </div>

          <div className="text-[9px] leading-snug" style={{ color: 'var(--aegis-muted)' }}>
            0&deg; = front. Rotate clockwise. Mark each position to sample RSSI.
          </div>
          <div className="flex gap-2">
            <button onClick={onFeed} className="px-3 py-1.5 rounded text-xs font-medium flex-1"
                    style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
              Mark {bearingAngle}&deg;
            </button>
            <button onClick={onStop} className="px-3 py-1.5 rounded text-xs font-medium"
                    style={{ background: 'var(--aegis-warning)', color: 'var(--aegis-on-color)' }}>
              Done
            </button>
          </div>
        </div>
      ) : (
        <button onClick={onStart} className="px-3 py-1 rounded text-xs font-medium"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)', color: 'var(--aegis-accent)' }}>
          Start 360&deg; Scan
        </button>
      )}
      {bearingDeg != null && !scanning && (
        <div className="mt-2 text-xs font-bold" style={{ color: 'var(--aegis-accent)' }}>
          Estimated bearing: {Math.round(bearingDeg)}&deg;
        </div>
      )}
    </div>
  )
}


function BearingLockCard({ bearingDeg, bearingLock, lockActive, onStartLock, onStopLock }) {
  const GUIDANCE = {
    hold: { text: 'HOLD COURSE -- signal stable/improving', color: 'var(--aegis-success)', bg: 'color-mix(in srgb, var(--aegis-success) 15%, transparent)' },
    closing: { text: 'CLOSING IN -- signal strengthening', color: 'var(--aegis-success)', bg: 'color-mix(in srgb, var(--aegis-success) 15%, transparent)' },
    sweep: { text: 'SWEEP -- signal weakening, adjust heading', color: 'var(--aegis-warning)', bg: 'color-mix(in srgb, var(--aegis-warning) 15%, transparent)' },
    reverse: { text: 'REVERSE -- signal dropping, wrong direction', color: 'var(--aegis-danger)', bg: 'color-mix(in srgb, var(--aegis-danger) 15%, transparent)' },
  }

  return (
    <div className="rounded p-3" style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
      <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>BEARING LOCK</div>
      {lockActive ? (
        <div className="space-y-2">
          {/* Mini compass */}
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
                {Math.round(bearingLock.bearing_deg || 0)}&deg;
              </div>
              <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                {Math.round((bearingLock.confidence || 0) * 100)}% conf
              </div>
            </div>
          </div>

          {/* Guidance */}
          {(() => {
            const g = GUIDANCE[bearingLock.guidance] || { text: 'Acquiring...', color: 'var(--aegis-muted)', bg: 'transparent' }
            return (
              <div className="rounded px-2 py-1.5" style={{ background: g.bg }}>
                <div className="text-xs font-bold" style={{ color: g.color }}>{g.text}</div>
              </div>
            )
          })()}

          {/* Delta RSSI */}
          <div className="flex gap-3 text-[10px]">
            <div>
              <div style={{ color: 'var(--aegis-muted)' }}>Lock RSSI</div>
              <div className="font-mono font-medium" style={{ color: 'var(--aegis-text)' }}>{bearingLock.initial_rssi} dBm</div>
            </div>
            <div>
              <div style={{ color: 'var(--aegis-muted)' }}>Current</div>
              <div className="font-mono font-medium" style={{ color: 'var(--aegis-text)' }}>{bearingLock.current_rssi} dBm</div>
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

          <button onClick={onStopLock} className="w-full px-3 py-1 rounded text-xs font-medium"
                  style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>
            Release Lock
          </button>
        </div>
      ) : (
        <button onClick={onStartLock} className="px-3 py-1 rounded text-xs font-medium"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)', color: 'var(--aegis-accent)' }}>
          Lock Bearing ({Math.round(bearingDeg)}&deg;)
        </button>
      )}
    </div>
  )
}
