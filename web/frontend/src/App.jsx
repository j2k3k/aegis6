import { useSSE } from './hooks/useSSE'
import { useKeyboard } from './hooks/useKeyboard'
import { apiFetch } from './hooks/useApi'
import { IconCheck, IconX } from './components/Icons'
import { StatusBar } from './components/StatusBar/StatusBar'
import { MonitorView } from './components/Monitor/MonitorView'
import { AlertToast } from './components/AlertToast'
import { ActionToast } from './components/ActionToast'
import { AlertTicker } from './components/shared/AlertTicker'
import { ErrorBoundary } from './components/ErrorBoundary'
import { LoginGate } from './components/LoginGate'
import { useSoundAlerts } from './components/SoundAlerts'
import { useSystemStore } from './stores/systemStore'
import { useDeviceStore } from './stores/deviceStore'
import { useEventStore } from './stores/eventStore'
import { useUIStore, MODES } from './stores/uiStore'
import { SidePanelToggles, NotesPanel, AgentPanel } from './components/SidePanel'
import { useState, useEffect, lazy, Suspense } from 'react'

// Lazy-loaded mode views (only Monitor is eagerly loaded — it's the default mode)
const InvestigateView = lazy(() => import('./components/Investigate/InvestigateView').then(m => ({ default: m.InvestigateView })))
const HuntView = lazy(() => import('./components/Hunt/HuntView').then(m => ({ default: m.HuntView })))
const DashboardView = lazy(() => import('./components/Dashboard/DashboardView').then(m => ({ default: m.DashboardView })))

// Lazy-loaded overlay panels (accessible via CommandPalette)
const BaselinePanel = lazy(() => import('./components/BaselinePanel').then(m => ({ default: m.BaselinePanel })))
const ExportPanel = lazy(() => import('./components/ExportPanel').then(m => ({ default: m.ExportPanel })))
const MissionPanel = lazy(() => import('./components/MissionPanel').then(m => ({ default: m.MissionPanel })))
const SetupWizard = lazy(() => import('./components/SetupWizard').then(m => ({ default: m.SetupWizard })))

export default function App() {
  return (
    <LoginGate>
      <AuthenticatedApp />
    </LoginGate>
  )
}

/**
 * Main app shell — only mounts after LoginGate confirms authentication.
 * This ensures useSSE() and other hooks don't fire before we have a session.
 */
function AuthenticatedApp() {
  useSSE()
  useKeyboard()

  const connected = useSystemStore(s => s.connected)
  const mode = useUIStore(s => s.mode)
  const setupWizardOpen = useUIStore(s => s.setupWizardOpen)
  const baselineOpen = useUIStore(s => s.baselineOpen)
  const exportOpen = useUIStore(s => s.exportOpen)
  const missionOpen = useUIStore(s => s.missionOpen)

  const [soundEnabled, setSoundEnabled] = useState(() => {
    try { return localStorage.getItem('aegis-sound') !== 'false' } catch { return true }
  })
  useSoundAlerts(soundEnabled)

  // Handle ?investigate=MAC query param (e.g. from Hunt "View Device Detail" new-tab link)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const mac = params.get('investigate')
    if (mac) {
      // Clean up URL so it doesn't re-trigger on refresh
      window.history.replaceState({}, '', window.location.pathname)
      // Small delay to let stores initialize
      setTimeout(() => {
        useUIStore.getState().enterInvestigate('device', decodeURIComponent(mac))
      }, 500)
    }
  }, [])

  // First-run setup prompt
  useEffect(() => {
    const checkSetup = async () => {
      try {
        if (localStorage.getItem('aegis-setup-dismissed')) return
      } catch { /* private browsing */ }
      try {
        const data = await apiFetch('/api/infrastructure/needs-setup', {}, { retries: 1 })
        if (data && data.needs_setup) {
          useUIStore.getState().setSetupWizardOpen(true)
          // Don't set dismiss flag here — set it on wizard completion
          // so the wizard re-opens if the user refreshes without finishing
        }
      } catch (err) {
        if (import.meta.env.DEV) console.warn('[setup] needs-setup check failed:', err.message)
      }
    }
    const timer = setTimeout(checkSetup, 3000)
    return () => clearTimeout(timer)
  }, [])

  return (
    <div className="flex flex-col h-screen overflow-hidden">
      <ErrorBoundary name="StatusBar">
        <StatusBar />
      </ErrorBoundary>

      {!connected && (
        <div className="flex items-center justify-center gap-2 px-3 py-1 text-xs font-medium"
             style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}
             role="alert">
          <span style={{ animation: 'statusPulse 1.5s ease-in-out infinite', width: 10, height: 10, borderRadius: '50%', background: 'var(--aegis-on-color)', display: 'inline-block' }} />
          Connection lost -- reconnecting...
        </div>
      )}

      <ReplayCompleteBanner />

      {/* Mode Router — each mode gets full viewport */}
      <div className="flex-1 overflow-hidden" id="main-panels" role="main" aria-live="polite">
        {mode === MODES.MONITOR && (
          <ErrorBoundary name="Monitor">
            <MonitorView />
          </ErrorBoundary>
        )}
        {mode === MODES.INVESTIGATE && (
          <ErrorBoundary name="Investigate">
            <Suspense fallback={null}>
              <InvestigateView />
            </Suspense>
          </ErrorBoundary>
        )}
        {mode === MODES.HUNT && (
          <ErrorBoundary name="Hunt">
            <Suspense fallback={null}>
              <HuntView />
            </Suspense>
          </ErrorBoundary>
        )}
        {mode === MODES.DASHBOARD && (
          <ErrorBoundary name="Dashboard">
            <Suspense fallback={null}>
              <DashboardView />
            </Suspense>
          </ErrorBoundary>
        )}
      </div>

      <AlertTicker />
      <AlertToast />
      <ActionToast />

      {/* Side panels — accessible from every page */}
      <SidePanelToggles />
      <NotesPanel />
      <AgentPanel />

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
              onClose={() => {
                useUIStore.getState().setSetupWizardOpen(false)
                try { localStorage.setItem('aegis-setup-dismissed', '1') } catch {}
              }}
              onComplete={() => {
                useUIStore.getState().setSetupWizardOpen(false)
                try { localStorage.setItem('aegis-setup-dismissed', '1') } catch {}
              }}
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

  // Auto-dismiss after 30 seconds
  useEffect(() => {
    if (!replayComplete) return
    const timer = setTimeout(dismiss, 30000)
    return () => clearTimeout(timer)
  }, [replayComplete, dismiss])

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
