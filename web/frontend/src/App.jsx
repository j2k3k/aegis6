import { useSSE } from './hooks/useSSE'
import { CommandBar } from './components/CommandBar'
import { DevicePanel } from './components/DevicePanel/DevicePanel'
import { Timeline } from './components/Timeline/Timeline'
import { SystemTray } from './components/SystemTray/SystemTray'
import { AlertToast } from './components/AlertToast'
import { ResizeHandle } from './components/ResizeHandle'
import { ErrorBoundary } from './components/ErrorBoundary'
import { useSystemStore } from './stores/systemStore'
import { useDeviceStore } from './stores/deviceStore'
import { useEventStore } from './stores/eventStore'
import { useState, useCallback, useEffect } from 'react'

export default function App() {
  useSSE()
  const systemTrayOpen = useSystemStore(s => s.systemTrayOpen)
  const deviceCollapsed = useDeviceStore(s => s.panelCollapsed)
  const timelineCollapsed = useEventStore(s => s.panelCollapsed)
  const [splitPercent, setSplitPercent] = useState(55)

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
      // Escape → clear selection + close system tray
      if (e.key === 'Escape') {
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
      // R → toggle PCAP
      if (e.key === 'r' || e.key === 'R') {
        // Handled by CommandBar's PCAP button
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [])

  const leftWidth = deviceCollapsed ? '48px' : timelineCollapsed ? 'calc(100% - 48px)' : `${splitPercent}%`
  const rightWidth = timelineCollapsed ? '48px' : deviceCollapsed ? 'calc(100% - 48px)' : `${100 - splitPercent}%`

  return (
    <div className="flex flex-col h-screen overflow-hidden">
      <ErrorBoundary name="CommandBar">
        <CommandBar />
      </ErrorBoundary>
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
      {systemTrayOpen && (
        <ErrorBoundary name="SystemTray">
          <SystemTray />
        </ErrorBoundary>
      )}
    </div>
  )
}
