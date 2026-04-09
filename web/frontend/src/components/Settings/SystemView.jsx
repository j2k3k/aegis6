import { useUIStore } from '../../stores/uiStore'
import { HardwarePanel } from './HardwarePanel'
import { RulesEngine } from './RulesEngine'
import { ThresholdsPanel } from './ThresholdsPanel'
import { ServiceHealth } from './ServiceHealth'
import { DiscoveryScan } from './DiscoveryScan'
import { DebugPanel } from './DebugPanel'
import { TimeSettings } from './TimeSettings'
import { SecurityPanel } from './SecurityPanel'
import { IngestionFiltersPanel } from './IngestionFiltersPanel'
import { ErrorBoundary } from '../ErrorBoundary'

const SYSTEM_SUBTABS = [
  { id: 'hardware', label: 'Hardware' },
  { id: 'collection', label: 'Collection' },
  { id: 'rules', label: 'Rules' },
  { id: 'thresholds', label: 'Thresholds' },
  { id: 'services', label: 'Services' },
  { id: 'discovery', label: 'Discovery' },
  { id: 'display', label: 'Display' },
  { id: 'security', label: 'Security' },
  { id: 'debug', label: 'Debug' },
]

export function SystemView() {
  const subtab = useUIStore(s => s.settingsTab)
  const setSubtab = useUIStore(s => s.setSettingsTab)

  return (
    <div className="flex flex-col h-full" style={{ background: 'var(--aegis-bg)' }}>
      {/* Sub-tab bar — glowing underline */}
      <div className="glow-tabs shrink-0" role="tablist">
        {SYSTEM_SUBTABS.map(st => (
          <button key={st.id}
                  onClick={() => setSubtab(st.id)}
                  className={`glow-tab${subtab === st.id ? ' glow-tab--active' : ''}`}
                  role="tab" aria-selected={subtab === st.id}>
            {st.label}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-4">
        <ErrorBoundary name="System">
          {subtab === 'hardware' && <HardwarePanel />}
          {subtab === 'collection' && <IngestionFiltersPanel />}
          {subtab === 'rules' && <RulesEngine />}
          {subtab === 'thresholds' && <ThresholdsPanel />}
          {subtab === 'services' && <ServiceHealth />}
          {subtab === 'discovery' && <DiscoveryScan />}
          {subtab === 'display' && <TimeSettings />}
          {subtab === 'security' && <SecurityPanel />}
          {subtab === 'debug' && <DebugPanel />}
        </ErrorBoundary>
      </div>
    </div>
  )
}
