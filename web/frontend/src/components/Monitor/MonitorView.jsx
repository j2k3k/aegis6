import { useDeviceStore } from '../../stores/deviceStore'
import { useUIStore } from '../../stores/uiStore'
import { IconX } from '../Icons'
import { QuickFilters } from '../DevicePanel/QuickFilters'
import { DeviceTable } from '../DevicePanel/DeviceTable'
import { DeviceHistoryTable } from '../DevicePanel/DeviceHistoryTable'
import { DeviceDetail } from '../DevicePanel/DeviceDetail'
import { ContextBar } from './ContextBar'
import { EventDrawer } from './EventDrawer'
import { ErrorBoundary } from '../ErrorBoundary'
import { useState, useCallback } from 'react'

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

  const handleTabSwitch = useCallback((mode) => {
    setViewMode(mode)
  }, [setViewMode])

  const liveCount = wifiDevices.length + bleDevices.length
  const historyCount = Object.keys(deviceHistory).length

  return (
    <div className="flex flex-col h-full">
      {/* Tab bar: Live / History — glowing underline */}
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
        </div>
      </div>

      {/* Filters or History search */}
      {viewMode === 'live' ? (
        <QuickFilters />
      ) : (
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
          {viewMode === 'live' ? <DeviceTable /> : <DeviceHistoryTable />}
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
