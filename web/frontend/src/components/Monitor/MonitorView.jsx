import { useDeviceStore } from '../../stores/deviceStore'
import { useUIStore } from '../../stores/uiStore'
import { IconX } from '../Icons'
import { QuickFilters } from '../DevicePanel/QuickFilters'
import { DeviceTable } from '../DevicePanel/DeviceTable'
import { DeviceHistoryTable } from '../DevicePanel/DeviceHistoryTable'
import { DeviceDetail } from '../DevicePanel/DeviceDetail'
import { DeviceSearchPanel } from '../DevicePanel/DeviceSearchPanel'
import { ContextBar } from './ContextBar'
import { EventDrawer } from './EventDrawer'
import { ErrorBoundary } from '../ErrorBoundary'
import { showToast } from '../ActionToast'
import { useState, useCallback, useEffect, useRef } from 'react'

/**
 * MONITOR mode — Full-screen device table.
 * Home base for the analyst. Clean, focused, no competing panels.
 */
export function MonitorView() {
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const deviceHistory = useDeviceStore(s => s.deviceHistory)
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const viewMode = useDeviceStore(s => s.viewMode)
  const setViewMode = useDeviceStore(s => s.setViewMode)
  const historySearchQuery = useDeviceStore(s => s.historySearchQuery)
  const setHistorySearchQuery = useDeviceStore(s => s.setHistorySearchQuery)
  const eventDrawerOpen = useUIStore(s => s.eventDrawerOpen)

  // Search panel state
  const [searchOpen, setSearchOpen] = useState(false)

  // History pause state
  const [historyPaused, setHistoryPaused] = useState(false)

  // PCAP capture state
  const [pcapActive, setPcapActive] = useState(false)
  const [pcapFile, setPcapFile] = useState(null)
  const [pcapLoading, setPcapLoading] = useState(false)
  const pcapTimerRef = useRef(0)
  const pcapIntervalRef = useRef(null)
  const [pcapElapsed, setPcapElapsed] = useState(0)

  // Poll PCAP active state on mount (in case we refreshed mid-capture)
  useEffect(() => {
    // No status endpoint exists — just start fresh. The backend auto-stops on restart anyway.
    return () => { if (pcapIntervalRef.current) clearInterval(pcapIntervalRef.current) }
  }, [])

  const togglePcap = useCallback(async () => {
    setPcapLoading(true)
    try {
      if (pcapActive) {
        const res = await fetch('/api/pcap/stop', { method: 'POST' })
        const data = await res.json()
        setPcapActive(false)
        setPcapFile(data.file || null)
        if (pcapIntervalRef.current) { clearInterval(pcapIntervalRef.current); pcapIntervalRef.current = null }
        showToast(`PCAP saved: ${data.file || 'capture complete'}`)
      } else {
        const res = await fetch('/api/pcap/start', { method: 'POST', headers: { 'X-Confirm': 'yes' } })
        const data = await res.json()
        if (res.ok) {
          setPcapActive(true)
          setPcapFile(data.file || null)
          pcapTimerRef.current = Date.now()
          setPcapElapsed(0)
          pcapIntervalRef.current = setInterval(() => {
            setPcapElapsed(Math.floor((Date.now() - pcapTimerRef.current) / 1000))
          }, 1000)
          showToast('PCAP capture started')
        } else {
          showToast(data.message || 'Failed to start capture', 'error')
        }
      }
    } catch {
      showToast('PCAP request failed', 'error')
    } finally {
      setPcapLoading(false)
    }
  }, [pcapActive])

  const formatElapsed = (s) => {
    const m = Math.floor(s / 60)
    const sec = s % 60
    return `${m}:${sec.toString().padStart(2, '0')}`
  }

  const handleTabSwitch = useCallback((mode) => {
    setViewMode(mode)
  }, [setViewMode])

  const liveCount = wifiDevices.length + bleDevices.length
  const historyCount = Object.keys(deviceHistory).length

  return (
    <div className="flex flex-col h-full">
      {/* Tab bar: Live / History + PCAP capture */}
      <div className="flex items-center justify-between border-b shrink-0"
           style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
        <div className="glow-tabs" role="tablist" style={{ borderBottom: 'none' }}>
          <button
            onClick={() => handleTabSwitch('live')}
            className={`glow-tab${viewMode === 'live' ? ' glow-tab--active' : ''}`}
            role="tab" aria-selected={viewMode === 'live'}>
            Live
            <span className="px-1 py-0.5 rounded text-[9px] font-medium"
                  style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
              {liveCount}
            </span>
          </button>
          <button
            onClick={() => handleTabSwitch('history')}
            className={`glow-tab${viewMode === 'history' ? ' glow-tab--active' : ''}`}
            role="tab" aria-selected={viewMode === 'history'}>
            History
            <span className="px-1 py-0.5 rounded text-[9px] font-medium"
                  style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
              {historyCount}
            </span>
          </button>
          {viewMode === 'history' && (
            <button
              onClick={() => setHistoryPaused(p => !p)}
              className="ml-1 px-2 py-0.5 rounded text-[10px] font-bold"
              style={{
                background: historyPaused ? 'var(--aegis-warning)' : 'var(--aegis-bg)',
                color: historyPaused ? '#000' : 'var(--aegis-muted)',
                border: `1px solid ${historyPaused ? 'var(--aegis-warning)' : 'var(--aegis-border)'}`,
                cursor: 'pointer',
              }}
              title={historyPaused ? 'Resume auto-update' : 'Pause auto-update'}>
              {historyPaused ? '▶ Resume' : '⏸ Pause'}
            </button>
          )}
        </div>

        {/* Device search + PCAP capture toggle */}
        <div className="flex items-center gap-2 pr-3">
          <button
            onClick={() => setSearchOpen(v => !v)}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-bold"
            style={{
              background: searchOpen ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
              color: searchOpen ? 'var(--aegis-on-color)' : 'var(--aegis-text)',
              border: `1px solid ${searchOpen ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
            }}
            title="Search devices by MAC, OUI, vendor, or SSID"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            Search
          </button>
        </div>
        <div className="flex items-center gap-2 pr-3">
          <button
            onClick={togglePcap}
            disabled={pcapLoading}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-bold"
            style={{
              background: pcapActive ? 'var(--aegis-danger)' : 'var(--aegis-bg)',
              color: pcapActive ? 'var(--aegis-on-color)' : 'var(--aegis-text)',
              border: `1px solid ${pcapActive ? 'var(--aegis-danger)' : 'var(--aegis-border)'}`,
              cursor: pcapLoading ? 'wait' : 'pointer',
              opacity: pcapLoading ? 0.6 : 1,
            }}
            title={pcapActive ? 'Stop PCAP capture' : 'Start capturing all ingested packets to PCAP file'}
          >
            {pcapActive ? (
              <>
                <span className="w-2 h-2 rounded-full" style={{ background: 'var(--aegis-on-color)', animation: 'pulse 1s infinite' }} />
                REC {formatElapsed(pcapElapsed)}
              </>
            ) : (
              <>
                <span className="w-2 h-2 rounded-full" style={{ background: 'var(--aegis-danger)' }} />
                Record PCAP
              </>
            )}
          </button>
        </div>
      </div>

      {/* Filters */}
      <QuickFilters mode={viewMode} />

      {/* History search bar */}
      {viewMode === 'history' && (
        <div className="flex items-center gap-2 px-3 py-1.5 border-b shrink-0"
             style={{ borderColor: 'var(--aegis-border)' }}>
          <input
            aria-label="Search device history"
            type="text"
            value={historySearchQuery}
            onChange={e => setHistorySearchQuery(e.target.value)}
            placeholder="Search MAC, SSID, vendor..."
            className="flex-1 px-2 py-1 rounded border text-[11px] outline-none"
            style={{
              background: 'var(--aegis-bg)',
              borderColor: 'var(--aegis-border)',
              color: 'var(--aegis-text)',
            }}
          />
          {historySearchQuery && (
            <button
              onClick={() => setHistorySearchQuery('')}
              className="text-[11px] px-1.5 py-0.5 rounded"
              style={{ color: 'var(--aegis-muted)' }}>
              Clear
            </button>
          )}
        </div>
      )}

      {/* Device table - full height */}
      <div className="flex-1 overflow-auto min-h-0">
        <ErrorBoundary name="DeviceTable">
          {viewMode === 'live' ? <DeviceTable /> : <DeviceHistoryTable paused={historyPaused} />}
        </ErrorBoundary>
      </div>

      {/* Event drawer (slide-up) */}
      {eventDrawerOpen && (
        <ErrorBoundary name="EventDrawer">
          <EventDrawer />
        </ErrorBoundary>
      )}

      {/* Context bar */}
      <ContextBar />

      {/* Device search panel */}
      {searchOpen && (
        <div className="fixed top-0 left-0 h-full z-40 flex" style={{ pointerEvents: 'none' }}>
          <div className="w-80 h-full"
               style={{ pointerEvents: 'auto', borderRight: '2px solid var(--aegis-accent)' }}>
            <ErrorBoundary name="DeviceSearch">
              <DeviceSearchPanel onClose={() => setSearchOpen(false)} />
            </ErrorBoundary>
          </div>
        </div>
      )}

      {/* Device detail drawer */}
      {selectedBssid && (
        <div className="fixed top-0 right-0 h-full z-50 flex" style={{ pointerEvents: 'none' }}>
          <div className="flex-1"
               style={{ pointerEvents: 'auto' }}
               role="button"
               tabIndex={0}
               onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectDevice(null) } }}
               onClick={() => selectDevice(null)} />
          <div className="w-96 h-full overflow-auto"
               style={{ background: 'var(--aegis-bg2)', borderLeft: '2px solid var(--aegis-accent)', pointerEvents: 'auto' }}>
            <div className="flex items-center justify-between px-3 py-2 border-b sticky top-0"
                 style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
              <span className="font-mono text-xs">{selectedBssid}</span>
              <button onClick={() => selectDevice(null)} className="text-sm px-1 flex items-center"
                      style={{ color: 'var(--aegis-muted)' }} aria-label="Close device details">
                <IconX size={14} />
              </button>
            </div>
            <DeviceDetail />
          </div>
        </div>
      )}
    </div>
  )
}
