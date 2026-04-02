import { useSSE } from './hooks/useSSE'
import { apiFetch } from './hooks/useApi'
import { IconCheck, IconX } from './components/Icons'
import { CommandBar } from './components/CommandBar'
import { DevicePanel } from './components/DevicePanel/DevicePanel'
import { Timeline } from './components/Timeline/Timeline'
import { AlertToast } from './components/AlertToast'
import { ActionToast } from './components/ActionToast'
import { ResizeHandle } from './components/ResizeHandle'
import { ErrorBoundary } from './components/ErrorBoundary'
import { useSoundAlerts } from './components/SoundAlerts'
import { useSystemStore } from './stores/systemStore'
import { useDeviceStore } from './stores/deviceStore'
import { useEventStore } from './stores/eventStore'
import { useState, useCallback, useEffect, lazy, Suspense } from 'react'

// Lazy-loaded overlay/panel components (conditionally rendered)
const HuntOverlay = lazy(() => import('./components/HuntOverlay').then(m => ({ default: m.HuntOverlay })))
const BaselinePanel = lazy(() => import('./components/BaselinePanel').then(m => ({ default: m.BaselinePanel })))
const ExportPanel = lazy(() => import('./components/ExportPanel').then(m => ({ default: m.ExportPanel })))
const MissionPanel = lazy(() => import('./components/MissionPanel').then(m => ({ default: m.MissionPanel })))
const SetupWizard = lazy(() => import('./components/SetupWizard').then(m => ({ default: m.SetupWizard })))
const PostureDashboard = lazy(() => import('./components/PostureDashboard').then(m => ({ default: m.PostureDashboard })))
const OuiStatsPanel = lazy(() => import('./components/OuiStatsPanel').then(m => ({ default: m.OuiStatsPanel })))
const ChannelStatePanel = lazy(() => import('./components/ChannelStatePanel').then(m => ({ default: m.ChannelStatePanel })))
const MonitoredNetworksPanel = lazy(() => import('./components/MonitoredNetworksPanel').then(m => ({ default: m.MonitoredNetworksPanel })))
const DisconnectStatsPanel = lazy(() => import('./components/DisconnectStatsPanel'))
const AssetInventoryPanel = lazy(() => import('./components/AssetInventoryPanel'))
const SystemTray = lazy(() => import('./components/SystemTray/SystemTray').then(m => ({ default: m.SystemTray })))

export default function App() {
  useSSE()
  const connected = useSystemStore(s => s.connected)
  const systemTrayOpen = useSystemStore(s => s.systemTrayOpen)
  const deviceCollapsed = useDeviceStore(s => s.panelCollapsed)
  const timelineCollapsed = useEventStore(s => s.panelCollapsed)
  const [splitPercent, setSplitPercent] = useState(55)

  // Sprint 7 overlay states
  const [huntOpen, setHuntOpen] = useState(false)
  const [huntInitialMac, setHuntInitialMac] = useState('')
  const [baselineOpen, setBaselineOpen] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [missionOpen, setMissionOpen] = useState(false)
  const [setupWizardOpen, setSetupWizardOpen] = useState(false)
  const [postureOpen, setPostureOpen] = useState(false)
  const [ouiStatsOpen, setOuiStatsOpen] = useState(false)
  const [channelStateOpen, setChannelStateOpen] = useState(false)
  const [monitoredNetsOpen, setMonitoredNetsOpen] = useState(false)
  const [disconnectStatsOpen, setDisconnectStatsOpen] = useState(false)
  const [assetInventoryOpen, setAssetInventoryOpen] = useState(false)
  const [soundEnabled, setSoundEnabled] = useState(() => {
    try { return localStorage.getItem('aegis-sound') !== 'false' } catch { return true }
  })

  // Sound alerts hook
  useSoundAlerts(soundEnabled)

  // First-run setup prompt: check if infrastructure learning has been done
  // Only auto-prompt once per browser session to avoid nagging after skip
  useEffect(() => {
    const checkSetup = async () => {
      try {
        if (sessionStorage.getItem('aegis-setup-dismissed')) return
      } catch { /* private browsing */ }
      try {
        const data = await apiFetch('/api/infrastructure/needs-setup', {}, { retries: 1 })
        if (data && data.needs_setup) {
          setSetupWizardOpen(true)
          try { sessionStorage.setItem('aegis-setup-dismissed', '1') } catch {}
        }
      } catch { /* ignore — backend may not be ready yet */ }
    }
    const timer = setTimeout(checkSetup, 3000)
    return () => clearTimeout(timer)
  }, [])

  const toggleSound = useCallback(() => {
    setSoundEnabled(prev => {
      const next = !prev
      try { localStorage.setItem('aegis-sound', String(next)) } catch { /* private browsing */ }
      return next
    })
  }, [])

  useEffect(() => {
    const handler = (e) => {
      setHuntInitialMac(e.detail?.mac || '')
      setHuntOpen(true)
    }
    window.addEventListener('aegis-hunt-open', handler)
    return () => window.removeEventListener('aegis-hunt-open', handler)
  }, [])

  const handleResize = useCallback((percent) => {
    setSplitPercent(Math.min(80, Math.max(20, percent)))
  }, [])

  // Global keyboard shortcuts
  useEffect(() => {
    const handler = (e) => {
      // Cmd+K / Ctrl+K → focus omni-search
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault()
        document.getElementById('omni-search')?.focus()
      }
      // Escape → close overlays first (they have their own handlers), then clear selection
      if (e.key === 'Escape') {
        // If any overlay is open, let the overlay's own Escape handler close it — don't also clear state
        if (huntOpen || baselineOpen || exportOpen || missionOpen || setupWizardOpen || postureOpen || ouiStatsOpen || channelStateOpen || monitoredNetsOpen || disconnectStatsOpen || assetInventoryOpen) return
        useDeviceStore.getState().selectDevice(null)
        useDeviceStore.getState().setSearchQuery('')
        useEventStore.getState().setSelectedMacFilter(null)
        useSystemStore.getState().systemTrayOpen && useSystemStore.getState().toggleSystemTray()
      }
      // Ctrl+, → toggle system tray
      if (e.ctrlKey && e.key === ',') {
        e.preventDefault()
        useSystemStore.getState().toggleSystemTray()
      }
      // Don't handle number/letter keys if user is typing in an input
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return
      // 1 → clear filters
      if (e.key === '1') {
        const store = useDeviceStore.getState()
        store.activeFilters.forEach(f => store.toggleFilter(f))
      }
      // 2 → filter high risk
      if (e.key === '2') {
        const store = useDeviceStore.getState()
        if (!store.activeFilters.has('high_risk')) store.toggleFilter('high_risk')
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [huntOpen, baselineOpen, exportOpen, missionOpen, setupWizardOpen, postureOpen, ouiStatsOpen, channelStateOpen, monitoredNetsOpen, disconnectStatsOpen, assetInventoryOpen])

  const leftWidth = deviceCollapsed ? '48px' : timelineCollapsed ? 'calc(100% - 48px)' : `${splitPercent}%`
  const rightWidth = timelineCollapsed ? '48px' : deviceCollapsed ? 'calc(100% - 48px)' : `${100 - splitPercent}%`

  return (
    <div className="flex flex-col h-screen overflow-hidden">
      <ErrorBoundary name="CommandBar">
        <CommandBar
          onHunt={() => setHuntOpen(true)}
          onSetupWizard={() => setSetupWizardOpen(true)}
          onPosture={() => setPostureOpen(true)}
          onOuiStats={() => setOuiStatsOpen(true)}
          onChannelState={() => setChannelStateOpen(true)}
          onMonitoredNets={() => setMonitoredNetsOpen(true)}
          onDisconnectStats={() => setDisconnectStatsOpen(true)}
          onAssetInventory={() => setAssetInventoryOpen(true)}
          onBaseline={() => setBaselineOpen(true)}
          onExport={() => setExportOpen(true)}
          onMission={() => setMissionOpen(true)}
          soundEnabled={soundEnabled}
          onToggleSound={toggleSound}
        />
      </ErrorBoundary>
      {!connected && (
        <div className="flex items-center justify-center gap-2 px-3 py-1 text-xs font-medium"
             style={{ background: 'var(--aegis-danger)', color: '#fff' }}
             role="alert">
          <span style={{ animation: 'statusPulse 1.5s ease-in-out infinite', width: 10, height: 10, borderRadius: '50%', background: '#fff', display: 'inline-block' }} />
          Connection lost — reconnecting...
        </div>
      )}
      <ReplayCompleteBanner />
      <div className="flex flex-1 overflow-hidden" id="main-panels" role="main" aria-live="polite">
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
      </div>
      <AlertToast />
      <ActionToast />
      {systemTrayOpen && (
        <ErrorBoundary name="SystemTray">
          <Suspense fallback={null}>
            <SystemTray />
          </Suspense>
        </ErrorBoundary>
      )}

      {/* Sprint 7 overlays */}
      {huntOpen && (
        <ErrorBoundary name="HuntOverlay">
          <Suspense fallback={null}>
            <HuntOverlay onClose={() => { setHuntOpen(false); setHuntInitialMac('') }} initialMac={huntInitialMac} />
          </Suspense>
        </ErrorBoundary>
      )}
      {baselineOpen && (
        <ErrorBoundary name="BaselinePanel">
          <Suspense fallback={null}>
            <BaselinePanel onClose={() => setBaselineOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {exportOpen && (
        <ErrorBoundary name="ExportPanel">
          <Suspense fallback={null}>
            <ExportPanel onClose={() => setExportOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {missionOpen && (
        <ErrorBoundary name="MissionPanel">
          <Suspense fallback={null}>
            <MissionPanel onClose={() => setMissionOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {setupWizardOpen && (
        <ErrorBoundary name="SetupWizard">
          <Suspense fallback={null}>
            <SetupWizard
              onClose={() => setSetupWizardOpen(false)}
              onComplete={() => setSetupWizardOpen(false)}
            />
          </Suspense>
        </ErrorBoundary>
      )}
      {postureOpen && (
        <ErrorBoundary name="PostureDashboard">
          <Suspense fallback={null}>
            <PostureDashboard onClose={() => setPostureOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {ouiStatsOpen && (
        <ErrorBoundary name="OuiStatsPanel">
          <Suspense fallback={null}>
            <OuiStatsPanel onClose={() => setOuiStatsOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {channelStateOpen && (
        <ErrorBoundary name="ChannelStatePanel">
          <Suspense fallback={null}>
            <ChannelStatePanel onClose={() => setChannelStateOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {monitoredNetsOpen && (
        <ErrorBoundary name="MonitoredNetworksPanel">
          <Suspense fallback={null}>
            <MonitoredNetworksPanel onClose={() => setMonitoredNetsOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {disconnectStatsOpen && (
        <ErrorBoundary name="DisconnectStatsPanel">
          <Suspense fallback={null}>
            <DisconnectStatsPanel onClose={() => setDisconnectStatsOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
      {assetInventoryOpen && (
        <ErrorBoundary name="AssetInventoryPanel">
          <Suspense fallback={null}>
            <AssetInventoryPanel onClose={() => setAssetInventoryOpen(false)} />
          </Suspense>
        </ErrorBoundary>
      )}
    </div>
  )
}

function HealthCheckBanner() {
  const status = useSystemStore(s => s.status)
  const signals = useEventStore(s => s.signals)
  const [dismissed, setDismissed] = useState(false)
  // Re-check on every render (signals update via SSE every 5s)
  const issues = []
  if (status && signals.length > 0) {
    const now = Date.now() / 1000
    let latestTs = 0
    for (const s of signals) {
      const t = new Date(s.timestamp).getTime() / 1000
      if (!isNaN(t) && t > latestTs) latestTs = t
    }
    const ageSec = now - latestTs
    if (ageSec > 120) {
      issues.push(`Signal data is ${Math.round(ageSec / 60)}m stale`)
    }
  }
  const hasIssues = issues.length > 0

  if (!hasIssues || dismissed) return null

  return (
    <div className="flex items-center justify-between gap-3 px-4 py-2 text-xs"
         style={{ background: 'rgba(234, 179, 8, 0.15)', borderBottom: '1px solid var(--aegis-warning)' }}>
      <div className="flex items-center gap-3">
        <span className="font-bold" style={{ color: 'var(--aegis-warning)' }}>
          Backend Issue Detected
        </span>
        <span style={{ color: 'var(--aegis-muted)' }}>{issues.join(' · ')}</span>
        <span style={{ color: 'var(--aegis-muted)' }}>—</span>
        <span style={{ color: 'var(--aegis-text)' }}>Try restarting the application</span>
        <a href={window.location.origin}
           onClick={(e) => { e.preventDefault(); window.location.reload() }}
           className="px-2 py-0.5 rounded text-[10px] font-bold"
           style={{ background: 'var(--aegis-warning)', color: '#000', cursor: 'pointer' }}>
          Reload UI
        </a>
      </div>
      <button onClick={() => setDismissed(true)}
              className="px-2 py-0.5 rounded text-[10px] font-medium flex items-center"
              style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
        <IconX size={12} />
      </button>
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
