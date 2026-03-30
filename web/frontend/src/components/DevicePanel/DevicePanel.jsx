import { useDeviceStore } from '../../stores/deviceStore'
import { IconX } from '../Icons'
import { QuickFilters } from './QuickFilters'
import { DeviceTable } from './DeviceTable'
import { DeviceHistoryTable } from './DeviceHistoryTable'
import { DeviceDetail } from './DeviceDetail'
import { MeshGraph } from './MeshGraph'
import { MapView } from './MapView'
import { ResizableSection } from '../ResizableSection'
import { useState, useCallback } from 'react'

export function DevicePanel() {
  const panelCollapsed = useDeviceStore(s => s.panelCollapsed)
  const setPanelCollapsed = useDeviceStore(s => s.setPanelCollapsed)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const deviceHistory = useDeviceStore(s => s.deviceHistory)
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const viewMode = useDeviceStore(s => s.viewMode)
  const setViewMode = useDeviceStore(s => s.setViewMode)
  const historySearchQuery = useDeviceStore(s => s.historySearchQuery)
  const setHistorySearchQuery = useDeviceStore(s => s.setHistorySearchQuery)
  const [meshOpen, setMeshOpen] = useState(false)
  const [mapOpen, setMapOpen] = useState(false)

  const handleTabSwitch = useCallback((mode) => {
    setViewMode(mode)
  }, [setViewMode])

  if (panelCollapsed) {
    return (
      <div className="flex flex-col items-center py-4 h-full"
           style={{ background: 'var(--aegis-bg2)', borderRight: '1px solid var(--aegis-border)' }}>
        <button onClick={() => setPanelCollapsed(false)}
                className="text-xs px-1 py-2 rounded"
                style={{ color: 'var(--aegis-muted)', writingMode: 'vertical-rl' }}>
          Devices ▶
        </button>
      </div>
    )
  }

  const liveCount = wifiDevices.length + bleDevices.length
  const historyCount = Object.keys(deviceHistory).length

  return (
    <div className="flex flex-col h-full" style={{ background: 'var(--aegis-bg2)' }}>
      {/* Panel header with tabs */}
      <div className="flex items-center justify-between px-3 py-2 border-b shrink-0"
           style={{ borderColor: 'var(--aegis-border)' }}>
        <div className="flex items-center gap-1" role="tablist">
          {/* Tab: Live */}
          <button
            onClick={() => handleTabSwitch('live')}
            className="px-2.5 py-1 text-[11px] font-semibold rounded-t border-b-2 transition-colors"
            style={{
              color: viewMode === 'live' ? 'var(--aegis-text)' : 'var(--aegis-muted)',
              borderColor: viewMode === 'live' ? 'var(--aegis-accent)' : 'transparent',
              background: viewMode === 'live' ? 'var(--aegis-bg3)' : 'transparent',
            }}
            role="tab"
            aria-selected={viewMode === 'live'}>
            Live
            <span className="ml-1 px-1 py-0.5 rounded text-[9px] font-medium"
                  style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
              {liveCount}
            </span>
          </button>
          {/* Tab: History */}
          <button
            onClick={() => handleTabSwitch('history')}
            className="px-2.5 py-1 text-[11px] font-semibold rounded-t border-b-2 transition-colors"
            style={{
              color: viewMode === 'history' ? 'var(--aegis-text)' : 'var(--aegis-muted)',
              borderColor: viewMode === 'history' ? 'var(--aegis-accent)' : 'transparent',
              background: viewMode === 'history' ? 'var(--aegis-bg3)' : 'transparent',
            }}
            role="tab"
            aria-selected={viewMode === 'history'}>
            History
            <span className="ml-1 px-1 py-0.5 rounded text-[9px] font-medium"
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

      {/* Device table - live or history */}
      <div className="flex-1 overflow-auto min-h-0">
        {viewMode === 'live' ? <DeviceTable /> : <DeviceHistoryTable />}
      </div>

      {/* Mesh Graph (collapsible + resizable) - only in live view */}
      {viewMode === 'live' && (
        <ResizableSection title="Mesh Topology" open={meshOpen} onToggle={() => setMeshOpen(!meshOpen)}
                          defaultHeight={320} minHeight={150} maxHeight={700}>
          <MeshGraph />
        </ResizableSection>
      )}

      {/* Map View (collapsible + resizable) - only in live view */}
      {viewMode === 'live' && (
        <ResizableSection title="Map" open={mapOpen} onToggle={() => setMapOpen(!mapOpen)}
                          defaultHeight={250} minHeight={120} maxHeight={600}>
          <MapView />
        </ResizableSection>
      )}

      {/* Device detail drawer */}
      {selectedBssid && (
        <div className="fixed top-0 right-0 h-full z-50 flex" style={{ pointerEvents: 'none' }}>
          {/* Click-away backdrop */}
          <div className="flex-1" style={{ pointerEvents: 'auto' }} onClick={() => selectDevice(null)} />
          {/* Drawer panel */}
          <div className="w-96 h-full overflow-auto shadow-2xl"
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
