import { useEffect, useMemo } from 'react'
import { useSystemStore } from '../../stores/systemStore'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore, MODES } from '../../stores/uiStore'
import { CommandPalette } from './CommandPalette'

const MODE_LABELS = { monitor: 'Monitor', investigate: 'Investigate', hunt: 'Hunt' }

/**
 * StatusBar: replaces CommandBar with 5 focused zones.
 *
 *   [Logo + connection]  [Sensor status]  [Alert counter]  [--- search ---]  [Gear] [Mode]
 *
 * 15 toolbar buttons reduced to: search, gear, mode indicator.
 * Everything else is in Settings, CommandPalette actions, or contextual.
 */
export function StatusBar() {
  const connected = useSystemStore(s => s.connected)
  const status = useSystemStore(s => s.status)
  const mode = useUIStore(s => s.mode)
  const openSettings = useUIStore(s => s.openSettings)
  const enterMonitor = useUIStore(s => s.enterMonitor)
  const alerts = useEventStore(s => s.alerts)
  const reviewedAlerts = useEventStore(s => s.reviewedAlerts)
  const markAllReviewed = useEventStore(s => s.markAllReviewed)

  const isPcapMode = status?.ingest_mode === 'pcap'
  const startReplayPolling = useSystemStore(s => s.startReplayPolling)

  // Start replay polling when entering PCAP mode
  useEffect(() => {
    if (isPcapMode) startReplayPolling()
  }, [isPcapMode, startReplayPolling])

  const unreviewedCount = useMemo(() => {
    let count = 0
    for (const a of alerts) {
      const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
      if (!reviewedAlerts.has(key)) count++
    }
    return count
  }, [alerts, reviewedAlerts])

  const monitorActive = status?.monitor_mode ?? false
  const bleActive = status?.ble_active ?? false
  const gpsFix = status?.gps?.fix ?? false
  const gpsFixType = status?.gps?.fix_type ?? 'none'
  const currentChannel = status?.channel ?? '-'

  return (
    <div
      className="flex items-center gap-3 px-3 py-1.5 border-b shrink-0"
      role="toolbar"
      aria-label="Status bar"
      style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}
    >
      {/* Zone 1: Logo + connection indicator */}
      <div className="flex items-center gap-2 shrink-0">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent)"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M4.9 16.1C1 12.2 1 5.8 4.9 1.9" />
          <path d="M7.8 4.7a6.14 6.14 0 0 0-.8 7.5" />
          <circle cx="12" cy="9" r="2" />
          <path d="M16.2 4.7a6.14 6.14 0 0 1 .8 7.5" />
          <path d="M19.1 1.9a10.14 10.14 0 0 1 0 14.2" />
          <path d="M12 11v9" /><path d="M8 20h8" />
        </svg>
        <span className="font-bold text-sm tracking-wide" style={{ color: 'var(--aegis-accent-text)' }}>
          AEGIS-6
        </span>
        <span
          aria-label={connected ? 'Connected' : 'Disconnected'}
          title={connected ? 'SSE connected' : 'Connection lost'}
          style={{
            width: 8,
            height: 8,
            borderRadius: '50%',
            display: 'inline-block',
            background: connected ? 'var(--aegis-success)' : 'var(--aegis-danger)',
            boxShadow: connected ? '0 0 6px var(--aegis-success)' : '0 0 6px var(--aegis-danger)',
          }}
        />
      </div>

      {/* Zone 2: Sensor status badges */}
      <div
        className="flex items-center gap-2.5 px-2.5 py-1 rounded border text-[10px] shrink-0"
        style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg)' }}
      >
        {isPcapMode ? (
          <>
            <span className="font-bold" style={{ color: 'var(--aegis-cyan, var(--aegis-accent-text))' }}>
              PCAP REPLAY
            </span>
            <StatusDot active={connected} label="SSE" />
          </>
        ) : (
          <>
            <StatusDot active={monitorActive} label="MON" />
            <StatusDot active={bleActive} label="BLE" />
            <StatusDot
              active={gpsFix}
              warn={gpsFixType === 'WiFi'}
              label="GPS"
              title={gpsFix
                ? `GPS: ${gpsFixType} fix${gpsFixType === 'WiFi' ? ' (approximate)' : ''}`
                : 'GPS: no fix'}
            />
            <span
              className="flex items-center gap-1"
              style={{
                color: monitorActive ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                fontWeight: monitorActive ? 600 : 400,
              }}
            >
              <span style={{ color: 'var(--aegis-accent)', fontFamily: 'monospace' }}>CH</span> {currentChannel}
            </span>
          </>
        )}
      </div>

      {/* Zone 3: Alert counter badge */}
      {unreviewedCount > 0 && (
        <button
          className="relative flex items-center gap-1 px-2 py-1 text-[11px] rounded border font-medium shrink-0"
          onClick={markAllReviewed}
          title={`${unreviewedCount} unreviewed alert${unreviewedCount !== 1 ? 's' : ''} -- click to mark all reviewed`}
          style={{
            background: unreviewedCount >= 10 ? 'var(--aegis-danger)' : 'var(--aegis-bg)',
            borderColor: unreviewedCount >= 10 ? 'var(--aegis-danger)' : 'var(--aegis-risk-high)',
            color: unreviewedCount >= 10 ? '#fff' : 'var(--aegis-risk-high)',
            animation: unreviewedCount >= 20 ? 'pulse 1.5s infinite' : 'none',
          }}
        >
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
            <path d="M13.73 21a2 2 0 0 1-3.46 0" />
          </svg>
          <span className="font-bold">{unreviewedCount > 99 ? '99+' : unreviewedCount}</span>
        </button>
      )}

      {/* Zone 4: CommandPalette (search + actions) -- takes remaining space */}
      <div className="flex-1 flex justify-center">
        <CommandPalette />
      </div>

      {/* Zone 5: Gear + Mode indicator */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Gear button */}
        <button
          onClick={() => openSettings()}
          className="flex items-center px-2 py-1.5 rounded border text-[11px] font-medium"
          style={{
            background: 'var(--aegis-bg)',
            borderColor: 'var(--aegis-border)',
            color: 'var(--aegis-muted)',
          }}
          title="Settings (Ctrl+,)"
          aria-label="Open settings"
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2Z" />
            <circle cx="12" cy="12" r="3" />
          </svg>
        </button>

        {/* Mode indicator */}
        <button
          onClick={mode !== MODES.MONITOR ? enterMonitor : undefined}
          className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border text-[11px] font-bold shrink-0"
          style={{
            background: mode === MODES.HUNT ? 'var(--aegis-danger)' :
                        mode === MODES.INVESTIGATE ? 'var(--aegis-accent-bg)' : 'var(--aegis-bg)',
            borderColor: mode === MODES.HUNT ? 'var(--aegis-danger)' :
                         mode === MODES.INVESTIGATE ? 'var(--aegis-accent-bg)' : 'var(--aegis-border)',
            color: mode === MODES.MONITOR ? 'var(--aegis-muted)' : '#fff',
            cursor: mode !== MODES.MONITOR ? 'pointer' : 'default',
          }}
          title={mode !== MODES.MONITOR ? 'Click to return to Monitor (or press 1)' : 'Monitor mode'}
          aria-label={`Current mode: ${MODE_LABELS[mode]}`}
        >
          <ModeIcon mode={mode} />
          {MODE_LABELS[mode]}
        </button>
      </div>
    </div>
  )
}

function ModeIcon({ mode }) {
  if (mode === MODES.HUNT) {
    return (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
           strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" />
        <circle cx="12" cy="12" r="3" />
      </svg>
    )
  }
  if (mode === MODES.INVESTIGATE) {
    return (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
           strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="11" cy="11" r="8" />
        <path d="M21 21l-4.35-4.35" />
      </svg>
    )
  }
  // Monitor
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
         strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M2 20h.01M7 20v-4M12 20v-8M17 20V8M22 4v16" />
    </svg>
  )
}

function StatusDot({ active, label, warn, title: titleProp }) {
  const color = warn && active
    ? 'var(--aegis-warning)'
    : active ? 'var(--aegis-success)' : 'var(--aegis-border)'

  return (
    <span
      className="flex items-center gap-1"
      role="status"
      aria-label={`${label} ${active ? 'active' : 'inactive'}`}
      title={titleProp || `${label} ${active ? 'active' : 'inactive'}`}
      style={{ color: active ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}
    >
      <span
        aria-hidden="true"
        style={{
          width: 10,
          height: 10,
          borderRadius: '50%',
          display: 'inline-block',
          background: color,
          boxShadow: active ? `0 0 6px ${color}` : 'none',
          animation: active ? 'statusPulse 2s ease-in-out infinite' : 'none',
        }}
      />
      <span style={{ fontWeight: active ? 600 : 400, letterSpacing: '0.02em' }}>{label}</span>
    </span>
  )
}
