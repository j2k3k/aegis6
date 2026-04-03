import { useUIStore, DASHBOARD_TABS } from '../../stores/uiStore'
import { AnalyticsCharts } from '../Timeline/AnalyticsCharts'
import { MapView } from '../DevicePanel/MapView'
import { MeshGraph } from '../DevicePanel/MeshGraph'
import { EventFeed } from '../Timeline/EventFeed'
import { InvestigationsTab } from './InvestigationsTab'
import { ErrorBoundary } from '../ErrorBoundary'
import { useEventStore } from '../../stores/eventStore'

// SVG tab icons — no emoji
function TabIcon({ type }) {
  const props = { width: 14, height: 14, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round' }
  switch (type) {
    case 'events':
      return <svg {...props}><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" /><path d="M13.73 21a2 2 0 0 1-3.46 0" /></svg>
    case 'analytics':
      return <svg {...props}><path d="M2 20h.01M7 20v-4M12 20v-8M17 20V8M22 4v16" /></svg>
    case 'map':
      return <svg {...props}><path d="M1 6v16l7-4 8 4 7-4V2l-7 4-8-4-7 4Z" /><path d="M8 2v16" /><path d="M16 6v16" /></svg>
    case 'investigations':
      return <svg {...props}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z" /><path d="M14 2v6h6" /><path d="M16 13H8" /><path d="M16 17H8" /><path d="M10 9H8" /></svg>
    case 'mesh':
      return <svg {...props}><circle cx="5" cy="6" r="3" /><circle cx="19" cy="6" r="3" /><circle cx="12" cy="18" r="3" /><path d="M7.5 8l4 7.5M16.5 8l-4 7.5M8 6h8" /></svg>
    default: return null
  }
}

const TABS = [
  { key: DASHBOARD_TABS.EVENTS, label: 'Events' },
  { key: DASHBOARD_TABS.INVESTIGATIONS, label: 'Investigations' },
  { key: DASHBOARD_TABS.ANALYTICS, label: 'Analytics' },
  { key: DASHBOARD_TABS.MAP, label: 'Map' },
  { key: DASHBOARD_TABS.MESH, label: 'Mesh' },
]

/**
 * DASHBOARD mode — Events, Analytics, Map, Mesh.
 * Full-screen tabbed view. Each tab gets the full viewport to breathe.
 */
export function DashboardView() {
  const tab = useUIStore(s => s.dashboardTab)
  const setTab = useUIStore(s => s.setDashboardTab)
  const alerts = useEventStore(s => s.alerts)
  const investigations = useEventStore(s => s.investigations)
  const openInvCount = investigations.filter(i => i.status !== 'closed').length

  return (
    <div className="flex flex-col h-full" style={{ background: 'var(--aegis-bg)' }}>
      {/* Tab bar — glowing underline style */}
      <div className="glow-tabs shrink-0" role="tablist">
        {TABS.map(t => (
          <button
            key={t.key}
            onClick={() => setTab(t.key)}
            className={`glow-tab${tab === t.key ? ' glow-tab--active' : ''}`}
            role="tab" aria-selected={tab === t.key}>
            <TabIcon type={t.key} />
            <span>{t.label}</span>
            {t.key === DASHBOARD_TABS.EVENTS && alerts.length > 0 && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>
                {alerts.length}
              </span>
            )}
            {t.key === DASHBOARD_TABS.INVESTIGATIONS && openInvCount > 0 && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
                {openInvCount}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Tab content — full remaining height */}
      <div className={`flex-1 min-h-0 ${tab === DASHBOARD_TABS.ANALYTICS ? 'overflow-hidden' : 'overflow-auto'}`}>
        {tab === DASHBOARD_TABS.ANALYTICS && (
          <ErrorBoundary name="Analytics">
            <AnalyticsCharts fullScreen />
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.MAP && (
          <ErrorBoundary name="Map">
            <div className="h-full w-full">
              <MapView />
            </div>
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.MESH && (
          <ErrorBoundary name="Mesh">
            <div className="h-full w-full">
              <MeshGraph />
            </div>
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.INVESTIGATIONS && (
          <ErrorBoundary name="Investigations">
            <InvestigationsTab />
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.EVENTS && (
          <ErrorBoundary name="Events">
            <div className="flex flex-col h-full">
              <div className="flex-1 overflow-auto min-h-0">
                <EventFeed />
              </div>
            </div>
          </ErrorBoundary>
        )}

      </div>
    </div>
  )
}
