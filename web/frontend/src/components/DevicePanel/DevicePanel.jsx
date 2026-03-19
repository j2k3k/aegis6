import { useDeviceStore } from '../../stores/deviceStore'
import { QuickFilters } from './QuickFilters'
import { DeviceTable } from './DeviceTable'
import { DeviceDetail } from './DeviceDetail'
import { MeshGraph } from './MeshGraph'
import { MapView } from './MapView'
import { ResizableSection } from '../ResizableSection'
import { useState } from 'react'

export function DevicePanel() {
  const panelCollapsed = useDeviceStore(s => s.panelCollapsed)
  const setPanelCollapsed = useDeviceStore(s => s.setPanelCollapsed)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const [meshOpen, setMeshOpen] = useState(false)
  const [mapOpen, setMapOpen] = useState(false)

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

  const totalDevices = wifiDevices.length + bleDevices.length

  return (
    <div className="flex flex-col h-full" style={{ background: 'var(--aegis-bg2)' }}>
      {/* Panel header */}
      <div className="flex items-center justify-between px-3 py-2 border-b shrink-0"
           style={{ borderColor: 'var(--aegis-border)' }}>
        <div className="flex items-center gap-2">
          <span className="font-semibold text-sm">Device Intelligence</span>
          <span className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
            {totalDevices}
          </span>
        </div>
      </div>

      {/* Quick filters */}
      <QuickFilters />

      {/* Device table */}
      <div className="flex-1 overflow-auto min-h-0">
        <DeviceTable />
        {selectedBssid && <DeviceDetail />}
      </div>

      {/* Mesh Graph (collapsible + resizable) */}
      <ResizableSection title="Mesh Topology" open={meshOpen} onToggle={() => setMeshOpen(!meshOpen)}
                        defaultHeight={200} minHeight={100} maxHeight={500}>
        <MeshGraph />
      </ResizableSection>

      {/* Map View (collapsible + resizable) */}
      <ResizableSection title="Map" open={mapOpen} onToggle={() => setMapOpen(!mapOpen)}
                        defaultHeight={250} minHeight={120} maxHeight={600}>
        <MapView />
      </ResizableSection>
    </div>
  )
}
