import { useEffect, useMemo, useState } from 'react'
import { useSystemStore } from '../../stores/systemStore'
import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { useUIStore, MODES } from '../../stores/uiStore'
import { CommandPalette } from './CommandPalette'
import { AlertBadge } from './AlertBadge'
import { NavBtn, StatusDot } from './StatusWidgets'

/** Crosshair/target SVG icon for Hunt mode */
function HuntIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
         strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="10" />
      <circle cx="12" cy="12" r="3" />
      <line x1="12" y1="2" x2="12" y2="6" />
      <line x1="12" y1="18" x2="12" y2="22" />
      <line x1="2" y1="12" x2="6" y2="12" />
      <line x1="18" y1="12" x2="22" y2="12" />
    </svg>
  )
}

const MODE_LABELS = { monitor: 'Monitor', investigate: 'Investigate', hunt: 'Hunt', dashboard: 'Dashboard' }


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
  const dashboardTab = useUIStore(s => s.dashboardTab)
  const enterMonitor = useUIStore(s => s.enterMonitor)
  const enterHunt = useUIStore(s => s.enterHunt)
  const enterDashboard = useUIStore(s => s.enterDashboard)
  const enterSystem = useUIStore(s => s.enterSystem)
  const alerts = useEventStore(s => s.alerts)
  const reviewedAlerts = useEventStore(s => s.reviewedAlerts)
  const markAllReviewed = useEventStore(s => s.markAllReviewed)
  const deviceCount = useDeviceStore(s => s.wifiDevices.length)

  const isPcapMode = status?.ingest_mode === 'pcap'
  const startReplayPolling = useSystemStore(s => s.startReplayPolling)
  const ingestionFilters = useDeviceStore(s => s.ingestionFilters)
  const fetchIngestionFilters = useDeviceStore(s => s.fetchIngestionFilters)

  // Start replay polling when entering PCAP mode
  useEffect(() => {
    if (isPcapMode) startReplayPolling()
  }, [isPcapMode, startReplayPolling])

  // Fetch ingestion filters on mount
  useEffect(() => { fetchIngestionFilters() }, [fetchIngestionFilters])

  // Compute which filters are off
  const disabledFilters = useMemo(() => {
    if (!ingestionFilters) return []
    const off = []
    const ft = ingestionFilters.frame_types || {}
    const dc = ingestionFilters.device_classes || {}
    Object.entries(ft).forEach(([k, v]) => { if (!v) off.push(k) })
    Object.entries(dc).forEach(([k, v]) => { if (!v) off.push(k) })
    if (ingestionFilters.ble_enabled === false) off.push('BLE')
    return off
  }, [ingestionFilters])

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
    <div className="flex flex-col shrink-0">
    <div
      className="flex items-center gap-3 px-3 py-1 border-b"
      role="toolbar"
      aria-label="Status bar"
      style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}
    >
      {/* Zone 1: Logo + connection indicator */}
      <div className="flex items-center gap-2 shrink-0">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent)"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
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
            verticalAlign: 'middle',
            background: connected ? 'var(--aegis-success)' : 'var(--aegis-danger)',
            opacity: connected ? 1 : 0.8,
          }}
        />
      </div>

      {/* Zone 2: Sensor status badges */}
      <div
        className="flex items-center gap-2.5 px-2.5 py-1 rounded border text-[10px] shrink-0"
        style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg)' }}
      >
        {isPcapMode && (
          <span className="font-bold" style={{ color: 'var(--aegis-cyan, var(--aegis-accent-text))' }}>
            PCAP REPLAY
          </span>
        )}
        {isPcapMode ? (
          <StatusDot active={connected} label="SSE" />
        ) : (
          <>
            <StatusDot active={monitorActive} label="MON" />
            <StatusDot active={bleActive} label="BLE" />
          </>
        )}
        <StatusDot
          active={gpsFix}
          warn={gpsFixType === 'WiFi'}
          label="GPS"
          title={gpsFix
            ? `GPS: ${gpsFixType} fix${gpsFixType === 'WiFi' ? ' (approximate)' : ''}`
            : 'GPS: no fix'}
        />
        {!isPcapMode && (
          <span
            className="flex items-center gap-1"
            style={{
              color: monitorActive ? 'var(--aegis-text)' : 'var(--aegis-muted)',
              fontWeight: monitorActive ? 600 : 400,
            }}
          >
            <span style={{ color: 'var(--aegis-accent)', fontFamily: 'monospace' }}>CH</span> {currentChannel}
          </span>
        )}
      </div>

      {/* Device count (always visible) */}
      {deviceCount > 0 && (
        <span
          className="text-[10px] font-medium shrink-0 tabular-nums"
          style={{ color: 'var(--aegis-muted)' }}
        >
          {deviceCount} device{deviceCount !== 1 ? 's' : ''}
        </span>
      )}

      {/* Zone 3: Alert counter badge + dropdown */}
      {unreviewedCount > 0 && (
        <AlertBadge
          alerts={alerts}
          reviewedAlerts={reviewedAlerts}
          unreviewedCount={unreviewedCount}
          markAllReviewed={markAllReviewed}
        />
      )}

      {/* Zone 4: CommandPalette (search + actions) -- takes remaining space */}
      <div className="flex-1 flex justify-center">
        <CommandPalette />
      </div>

      {/* Zone 5: Dashboard / Monitor / System — three main panels */}
      <div className="flex items-center gap-1 shrink-0">
        <NavBtn label="Dashboard" active={mode === MODES.DASHBOARD && dashboardTab !== 'system'}
                onClick={() => enterDashboard()}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" />
            <rect x="3" y="14" width="7" height="7" /><rect x="14" y="14" width="7" height="7" />
          </svg>
        </NavBtn>
        <NavBtn label="Monitor" active={mode === MODES.MONITOR || mode === MODES.INVESTIGATE}
                onClick={() => enterMonitor()}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M2 20h.01M7 20v-4M12 20v-8M17 20V8M22 4v16" />
          </svg>
        </NavBtn>
        <NavBtn label="Hunt" active={mode === MODES.HUNT}
                onClick={() => enterHunt()}>
          <HuntIcon />
        </NavBtn>
        <NavBtn label="System" active={mode === MODES.DASHBOARD && dashboardTab === 'system'}
                onClick={() => enterSystem()}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2Z" />
            <circle cx="12" cy="12" r="3" />
          </svg>
        </NavBtn>
      </div>
    </div>

    {/* Filtered banner — persistent when any ingestion filter is off */}
    {disabledFilters.length > 0 && (
      <div
        className="flex items-center gap-2 px-3 py-1 border-b text-[10px]"
        style={{
          background: 'color-mix(in srgb, var(--aegis-warning) 10%, var(--aegis-bg))',
          borderColor: 'color-mix(in srgb, var(--aegis-warning) 30%, var(--aegis-border))',
          color: 'var(--aegis-warning)',
        }}
      >
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3" />
        </svg>
        <span>
          <strong>Filtered:</strong> {disabledFilters.join(', ')} OFF
        </span>
      </div>
    )}
    </div>
  )
}
