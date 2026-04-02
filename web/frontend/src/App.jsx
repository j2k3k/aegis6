import { useSSE } from './hooks/useSSE'
import { useKeyboard } from './hooks/useKeyboard'
import { apiFetch } from './hooks/useApi'
import { IconCheck, IconX } from './components/Icons'
import { StatusBar } from './components/StatusBar/StatusBar'
import { SettingsDrawer } from './components/Settings/SettingsDrawer'
import { DevicePanel } from './components/DevicePanel/DevicePanel'
import { Timeline } from './components/Timeline/Timeline'
import { AlertToast } from './components/AlertToast'
import { ActionToast } from './components/ActionToast'
import { AlertTicker } from './components/shared/AlertTicker'
import { ResizeHandle } from './components/ResizeHandle'
import { ErrorBoundary } from './components/ErrorBoundary'
import { useSoundAlerts } from './components/SoundAlerts'
import { useSystemStore } from './stores/systemStore'
import { useDeviceStore } from './stores/deviceStore'
import { useEventStore } from './stores/eventStore'
import { useUIStore, MODES } from './stores/uiStore'
import { InvestigateView } from './components/Investigate/InvestigateView'
import { HuntView } from './components/Hunt/HuntView'
import { useState, useCallback, useEffect, lazy, Suspense } from 'react'

// Lazy-loaded overlay panels (accessible via CommandPalette)
const BaselinePanel = lazy(() => import('./components/BaselinePanel').then(m => ({ default: m.BaselinePanel })))
const ExportPanel = lazy(() => import('./components/ExportPanel').then(m => ({ default: m.ExportPanel })))
const MissionPanel = lazy(() => import('./components/MissionPanel').then(m => ({ default: m.MissionPanel })))
const SetupWizard = lazy(() => import('./components/SetupWizard').then(m => ({ default: m.SetupWizard })))

export default function App() {
  useSSE()
  useKeyboard()

  const connected = useSystemStore(s => s.connected)
  const mode = useUIStore(s => s.mode)
  const settingsOpen = useUIStore(s => s.settingsOpen)
  const setupWizardOpen = useUIStore(s => s.setupWizardOpen)
  const baselineOpen = useUIStore(s => s.baselineOpen)
  const exportOpen = useUIStore(s => s.exportOpen)
  const missionOpen = useUIStore(s => s.missionOpen)
  const deviceCollapsed = useDeviceStore(s => s.panelCollapsed)
  const timelineCollapsed = useEventStore(s => s.panelCollapsed)
  const [splitPercent, setSplitPercent] = useState(55)

  const [soundEnabled, setSoundEnabled] = useState(() => {
    try { return localStorage.getItem('aegis-sound') !== 'false' } catch { return true }
  })
  useSoundAlerts(soundEnabled)

  // First-run setup prompt
  useEffect(() => {
    const checkSetup = async () => {
      try {
        if (sessionStorage.getItem('aegis-setup-dismissed')) return
      } catch { /* private browsing */ }
      try {
        const data = await apiFetch('/api/infrastructure/needs-setup', {}, { retries: 1 })
        if (data && data.needs_setup) {
          useUIStore.getState().setSetupWizardOpen(true)
          try { sessionStorage.setItem('aegis-setup-dismissed', '1') } catch {}
        }
      } catch { /* ignore */ }
    }
    const timer = setTimeout(checkSetup, 3000)
    return () => clearTimeout(timer)
  }, [])

  const handleResize = useCallback((percent) => {
    setSplitPercent(Math.min(80, Math.max(20, percent)))
  }, [])

  const leftWidth = deviceCollapsed ? '48px' : timelineCollapsed ? 'calc(100% - 48px)' : `${splitPercent}%`
  const rightWidth = timelineCollapsed ? '48px' : deviceCollapsed ? 'calc(100% - 48px)' : `${100 - splitPercent}%`

  return (
    <div className="flex flex-col h-screen overflow-hidden">
      <ErrorBoundary name="StatusBar">
        <StatusBar />
      </ErrorBoundary>

      {!connected && (
        <div className="flex items-center justify-center gap-2 px-3 py-1 text-xs font-medium"
             style={{ background: 'var(--aegis-danger)', color: '#fff' }}
             role="alert">
          <span style={{ animation: 'statusPulse 1.5s ease-in-out infinite', width: 10, height: 10, borderRadius: '50%', background: '#fff', display: 'inline-block' }} />
          Connection lost -- reconnecting...
        </div>
      )}

      <ReplayCompleteBanner />

      {/* Mode Router */}
      <div className="flex flex-1 overflow-hidden" id="main-panels" role="main" aria-live="polite">
        {mode === MODES.MONITOR && (
          <>
            <div style={{ width: leftWidth, transition: deviceCollapsed || timelineCollapsed ? 'width 0.2s' : 'none' }}
                 className="overflow-hidden flex flex-col">
              <ErrorBoundary name="DevicePanel">
                <DevicePanel />
              </ErrorBoundary>
            </div>
            {!deviceCollapsed && !timelineCollapsed && (
              <ResizeHandle onResize={handleResize} containerSelector="#main-panels" />
            )}
            <div style={{ width: rightWidth, transition: deviceCollapsed || timelineCollapsed ? 'width 0.2s' : 'none' }}
                 className="overflow-hidden flex flex-col">
              <ErrorBoundary name="Timeline">
                <Timeline />
              </ErrorBoundary>
            </div>
          </>
        )}
        {mode === MODES.INVESTIGATE && (
          <InvestigateView />
        )}
        {mode === MODES.HUNT && (
          <HuntView />
        )}
      </div>

      <AlertTicker />
      <AlertToast />
      <ActionToast />

      {/* Settings drawer (replaces SystemTray) */}
      {settingsOpen && <SettingsDrawer />}

      {/* Overlay panels (accessible via CommandPalette) */}
      {baselineOpen && (
        <ErrorBoundary name="BaselinePanel">
          <Suspense fallback={null}>
            <BaselinePanel onClose={() => useUIStore.getState().setBaselineOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {exportOpen && (
        <ErrorBoundary name="ExportPanel">
          <Suspense fallback={null}>
            <ExportPanel onClose={() => useUIStore.getState().setExportOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {missionOpen && (
        <ErrorBoundary name="MissionPanel">
          <Suspense fallback={null}>
            <MissionPanel onClose={() => useUIStore.getState().setMissionOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {setupWizardOpen && (
        <ErrorBoundary name="SetupWizard">
          <Suspense fallback={null}>
            <SetupWizard
              onClose={() => useUIStore.getState().setSetupWizardOpen(false)}
              onComplete={() => useUIStore.getState().setSetupWizardOpen(false)}
            />
          </Suspense>
        </ErrorBoundary>
      )}
    </div>
  )
}

function ReplayCompleteBanner() {
  const replayComplete = useSystemStore(s => s.replayComplete)
  const replayStatus = useSystemStore(s => s.replayStatus)
  const dismiss = useSystemStore(s => s.dismissReplayComplete)
  const alerts = useEventStore(s => s.alerts)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)

  if (!replayComplete || !replayStatus) return null

  return (
    <div className="flex items-center justify-between gap-3 px-4 py-2 text-xs"
         style={{ background: 'var(--aegis-bg3)', borderBottom: '1px solid var(--aegis-border)' }}>
      <div className="flex items-center gap-3">
        <span className="font-bold flex items-center gap-1" style={{ color: 'var(--aegis-success)' }}>
          <IconCheck size={14} />
          Replay Complete
        </span>
        {replayStatus.queue_total > 1 && (
          <span style={{ color: 'var(--aegis-muted)' }}>{replayStatus.queue_total} files</span>
        )}
        <span style={{ color: 'var(--aegis-muted)' }}>
          {replayStatus.packets_replayed?.toLocaleString()} packets
        </span>
        <span style={{ color: 'var(--aegis-muted)' }}>·</span>
        <span style={{ color: 'var(--aegis-muted)' }}>
          {wifiDevices.length} devices
        </span>
        <span style={{ color: 'var(--aegis-muted)' }}>·</span>
        <span style={{ color: alerts.length > 0 ? 'var(--aegis-warning)' : 'var(--aegis-muted)' }}>
          {alerts.length} alerts
        </span>
        {replayStatus.elapsed_sec > 0 && (
          <>
            <span style={{ color: 'var(--aegis-muted)' }}>·</span>
            <span style={{ color: 'var(--aegis-muted)' }}>
              {replayStatus.elapsed_sec}s @ {replayStatus.packets_per_sec} pkt/s
            </span>
          </>
        )}
      </div>
      <button onClick={dismiss}
              className="px-2 py-0.5 rounded text-[10px] font-medium flex items-center"
              style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
        <IconX size={12} />
      </button>
    </div>
  )
}
