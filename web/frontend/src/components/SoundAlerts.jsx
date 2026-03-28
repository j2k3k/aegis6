import { useEffect, useRef } from 'react'
import { useEventStore } from '../stores/eventStore'

// Web Audio API-based alert sounds (no external files needed)
// Reuse a single AudioContext to avoid browser limits (~6 contexts max)
let _audioCtx = null
function getAudioContext() {
  if (!_audioCtx || _audioCtx.state === 'closed') {
    _audioCtx = new (window.AudioContext || window.webkitAudioContext)()
  }
  // Resume if suspended (browsers suspend until user gesture)
  if (_audioCtx.state === 'suspended') _audioCtx.resume()
  return _audioCtx
}

function playAlertSound(severity) {
  try {
    const ctx = getAudioContext()
    const osc = ctx.createOscillator()
    const gain = ctx.createGain()
    osc.connect(gain)
    gain.connect(ctx.destination)

    if (severity === 'CRITICAL') {
      // Urgent two-tone alarm
      osc.type = 'square'
      osc.frequency.setValueAtTime(880, ctx.currentTime)
      osc.frequency.setValueAtTime(660, ctx.currentTime + 0.15)
      osc.frequency.setValueAtTime(880, ctx.currentTime + 0.3)
      gain.gain.setValueAtTime(0.15, ctx.currentTime)
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.5)
      osc.start(ctx.currentTime)
      osc.stop(ctx.currentTime + 0.5)
    } else {
      // Single tone for HIGH
      osc.type = 'sine'
      osc.frequency.setValueAtTime(660, ctx.currentTime)
      gain.gain.setValueAtTime(0.08, ctx.currentTime)
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.3)
      osc.start(ctx.currentTime)
      osc.stop(ctx.currentTime + 0.3)
    }
  } catch {
    // Audio context not available — silently skip
  }
}

export function useSoundAlerts(enabled) {
  const alerts = useEventStore(s => s.alerts)
  const lastAlertRef = useRef(null)

  useEffect(() => {
    if (!enabled || !alerts.length) return

    const latest = alerts[0]
    const key = `${latest.timestamp}-${latest.bssid}-${latest.anomaly_type}`

    if (key !== lastAlertRef.current) {
      lastAlertRef.current = key
      const sev = (typeof latest.severity === 'string' ? latest.severity : '').toUpperCase()
      if (sev === 'CRITICAL') {
        playAlertSound('CRITICAL')
      } else if (sev === 'HIGH') {
        playAlertSound('HIGH')
      }
    }
  }, [alerts, enabled])
}
