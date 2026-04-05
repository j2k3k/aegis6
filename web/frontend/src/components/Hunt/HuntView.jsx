import { useEffect, useRef, useCallback, lazy, Suspense } from 'react'
import { useHuntStore } from '../../stores/huntStore'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { showToast } from '../ActionToast'
import { HuntSetup } from './HuntSetup'
import { HuntRadar } from './HuntRadar'
import { HuntInfoPanel } from './HuntInfoPanel'
import { ErrorBoundary } from '../ErrorBoundary'

const MapView = lazy(() => import('../DevicePanel/MapView').then(m => ({ default: m.MapView })))

const STATE_LABELS = { idle: 'Idle', acquiring: 'Acquiring...', tracking: 'Tracking', converging: 'CONVERGING', lost: 'Signal Lost' }
const STATE_COLORS = { idle: 'var(--aegis-muted)', acquiring: 'var(--aegis-accent)', tracking: 'var(--aegis-info)', converging: 'var(--aegis-success)', lost: 'var(--aegis-danger)' }

/**
 * HuntView: full-screen hunt mode.
 * Setup form when idle, radar + map + info panel when active.
 * Layout: left column (radar top, map bottom), right column (info panel full height).
 * Geiger-counter audio runs here (view-level side effect).
 * Keyboard shortcuts: Space=mark bearing, Escape=stop/exit, M=mute, L=lock, B=scan.
 */
export function HuntView() {
  const telemetry = useEventStore(s => s.huntTelemetry)
  const rssiHistory = useHuntStore(s => s.rssiHistory)
  const updateRssiHistory = useHuntStore(s => s.updateRssiHistory)
  const resetOnIdle = useHuntStore(s => s.resetOnIdle)
  const stop = useHuntStore(s => s.stop)
  const exitHunt = useUIStore(s => s.exitHunt)

  const isActive = Boolean(telemetry && telemetry.state !== 'idle')
  const audioOn = useHuntStore(s => s.audioOn)
  const bearing = telemetry?.bearing || {}
  const bearingDeg = bearing.estimated_bearing
  const bearingLock = telemetry?.bearing_lock || {}
  const lockActive = bearingLock.active === true

  // Track RSSI history only when filtered_rssi changes
  useEffect(() => {
    updateRssiHistory(telemetry)
  }, [telemetry?.filtered_rssi, updateRssiHistory]) // eslint-disable-line react-hooks/exhaustive-deps

  // Reset when hunt goes idle
  useEffect(() => {
    if (telemetry?.state === 'idle') resetOnIdle()
  }, [telemetry?.state, resetOnIdle])

  // Geiger-counter audio
  const geigerRef = useRef(null)
  const audioCtxRef = useRef(null)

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
      } catch (err) { if (import.meta.env.DEV) console.warn('Geiger audio error:', err) }
    }, interval)

    return () => {
      if (geigerRef.current) { clearInterval(geigerRef.current); geigerRef.current = null }
    }
  }, [audioOn, telemetry?.filtered_rssi, telemetry?.state])

  // Cleanup audio context on unmount
  useEffect(() => {
    return () => { try { audioCtxRef.current?.close() } catch {} }
  }, [])

  const handleStop = useCallback(async () => {
    const result = await stop()
    if (result.ok) showToast('Hunt stopped')
    else showToast(result.message, 'error')
  }, [stop])

  // ── Keyboard shortcuts ──────────────────────────────────────────
  useEffect(() => {
    const handler = (e) => {
      // Don't intercept when typing in an input
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return

      const store = useHuntStore.getState()
      const telem = useEventStore.getState().huntTelemetry
      const active = telem && telem.state !== 'idle'

      switch (e.key) {
        case ' ':  // Space — mark bearing sample during scan
          if (active && telem?.bearing?.scanning) {
            e.preventDefault()
            store.feedBearingSample()
          }
          break
        case 'Escape':  // Escape — stop hunt or exit
          e.preventDefault()
          if (active) handleStop()
          else exitHunt()
          break
        case 'm':
        case 'M':  // M — mute/unmute
          if (active) {
            e.preventDefault()
            store.setAudioOn(!store.audioOn)
            showToast(store.audioOn ? 'Audio OFF' : 'Audio ON')
          }
          break
        case 'l':
        case 'L':  // L — lock/unlock bearing
          if (active && telem?.bearing?.estimated_bearing != null) {
            e.preventDefault()
            if (telem?.bearing_lock?.active) store.stopBearingLock()
            else store.startBearingLock()
          }
          break
        case 'b':
        case 'B':  // B — start bearing scan
          if (active && !telem?.bearing?.scanning) {
            e.preventDefault()
            store.startBearingScan()
          }
          break
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [handleStop, exitHunt])

  return (
    <div className="hunt-view">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-2 border-b"
           style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
        <div className="flex items-center gap-3">
          <span className="text-lg font-bold" style={{ color: 'var(--aegis-accent)' }}>HUNT MODE</span>
          {isActive && telemetry && (
            <span className="px-2 py-0.5 rounded text-xs font-bold"
                  style={{ background: STATE_COLORS[telemetry.state], color: 'var(--aegis-on-color)' }}>
              {STATE_LABELS[telemetry.state] || telemetry.state}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {isActive && (
            <>
              <span className="text-[9px] font-mono" style={{ color: 'var(--aegis-muted)' }}
                    title="Keyboard shortcuts: Space=mark, Esc=stop, M=mute, L=lock, B=scan">
                [?] shortcuts
              </span>
              <button onClick={handleStop} className="px-4 py-1.5 rounded text-xs font-bold"
                      style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>
                Stop Hunt
              </button>
            </>
          )}
          <button onClick={exitHunt} className="px-3 py-1.5 rounded text-xs font-medium"
                  style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
            Back
          </button>
        </div>
      </div>

      {/* Body */}
      {!isActive ? (
        <HuntSetup />
      ) : (
        <div className="hunt-body">
          {/* Left column: radar + map stacked */}
          <div className="flex flex-col gap-4 min-h-0">
            <div className="flex-1 min-h-0">
              <HuntRadar
                telemetry={telemetry}
                bearingDeg={bearingDeg}
                bearingLock={bearingLock}
                lockActive={lockActive}
              />
            </div>
            <div className="flex-1 min-h-0 rounded-lg overflow-hidden"
                 style={{ border: '1px solid var(--aegis-border)' }}>
              <ErrorBoundary name="HuntMap">
                <Suspense fallback={null}>
                  <MapView />
                </Suspense>
              </ErrorBoundary>
            </div>
          </div>
          {/* Right column: info panel */}
          <HuntInfoPanel
            telemetry={telemetry}
            rssiHistory={rssiHistory}
            bearingDeg={bearingDeg}
            bearingLock={bearingLock}
            lockActive={lockActive}
          />
        </div>
      )}
    </div>
  )
}
