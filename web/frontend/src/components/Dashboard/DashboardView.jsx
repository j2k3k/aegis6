import { useMemo, lazy, Suspense } from 'react'
import { useUIStore, DASHBOARD_TABS } from '../../stores/uiStore'
import { EventFeed } from '../Timeline/EventFeed'
import { NoteCompose } from '../Timeline/NoteCompose'
import { InvestigationsTab } from './InvestigationsTab'
import { SystemView } from '../Settings/SystemView'
import { ErrorBoundary } from '../ErrorBoundary'
import { useEventStore } from '../../stores/eventStore'

// Lazy-load heavy visualization components (recharts, leaflet, d3-force)
const AnalyticsCharts = lazy(() => import('../Timeline/AnalyticsCharts').then(m => ({ default: m.AnalyticsCharts })))
const MapView = lazy(() => import('../DevicePanel/MapView').then(m => ({ default: m.MapView })))
const MeshGraph = lazy(() => import('../DevicePanel/MeshGraph').then(m => ({ default: m.MeshGraph })))

// SVG tab icons
function TabIcon({ type }) {
  const props = { width: 14, height: 14, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': 'true' }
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
    case 'system':
      return <svg {...props}><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" /></svg>
    default: return null
  }
}

function LazyFallback() {
  return (
    <div className="flex items-center justify-center h-full text-xs" style={{ color: 'var(--aegis-muted)' }}>
      Loading...
    </div>
  )
}

const TABS = [
  { key: DASHBOARD_TABS.EVENTS, label: 'Events' },
  { key: DASHBOARD_TABS.INVESTIGATIONS, label: 'Investigations' },
  { key: DASHBOARD_TABS.ANALYTICS, label: 'Analytics' },
  { key: DASHBOARD_TABS.MAP, label: 'Map' },
  { key: DASHBOARD_TABS.MESH, label: 'Mesh' },
  { key: DASHBOARD_TABS.SYSTEM, label: 'System' },
]

/**
 * DASHBOARD mode — Events, Investigations, Analytics, Map, Mesh, System.
 * Full-screen tabbed view. Each tab gets the full viewport.
 */
export function DashboardView() {
  const tab = useUIStore(s => s.dashboardTab)
  const setTab = useUIStore(s => s.setDashboardTab)
  const alerts = useEventStore(s => s.alerts)
  const investigations = useEventStore(s => s.investigations)
  const openInvCount = useMemo(() => investigations.filter(i => i.status !== 'closed').length, [investigations])

  return (
    <div className="dashboard-view flex flex-col h-full" style={{ background: 'var(--aegis-bg)' }}>
      {/* Tab bar */}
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

      {/* Tab content */}
      <div className={`flex-1 min-h-0 ${tab === DASHBOARD_TABS.ANALYTICS ? 'overflow-hidden' : 'overflow-auto'}`}>
        {tab === DASHBOARD_TABS.EVENTS && (
          <ErrorBoundary name="Events">
            <EventsTabContent />
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.INVESTIGATIONS && (
          <ErrorBoundary name="Investigations">
            <InvestigationsTab />
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.ANALYTICS && (
          <ErrorBoundary name="Analytics">
            <Suspense fallback={<LazyFallback />}>
              <AnalyticsCharts fullScreen />
            </Suspense>
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.MAP && (
          <ErrorBoundary name="Map">
            <Suspense fallback={<LazyFallback />}>
              <div className="h-full w-full">
                <MapView />
              </div>
            </Suspense>
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.MESH && (
          <ErrorBoundary name="Mesh">
            <Suspense fallback={<LazyFallback />}>
              <div className="h-full w-full">
                <MeshGraph />
              </div>
            </Suspense>
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.SYSTEM && (
          <ErrorBoundary name="System">
            <SystemView />
          </ErrorBoundary>
        )}
      </div>
    </div>
  )
}

/**
 * Full-screen events tab with filter toolbar, event feed, and note compose.
 */
function EventsTabContent() {
  const timelineFilter = useEventStore(s => s.timelineFilter)
  const setTimelineFilter = useEventStore(s => s.setTimelineFilter)
  const severityFilters = useEventStore(s => s.severityFilters)
  const toggleSeverityFilter = useEventStore(s => s.toggleSeverityFilter)
  const paused = useEventStore(s => s.paused)
  const setPaused = useEventStore(s => s.setPaused)
  const alerts = useEventStore(s => s.alerts)

  const filterTabs = [
    { key: 'all', label: 'All' },
    { key: 'alerts', label: 'Alerts' },
    { key: 'ai', label: 'AI' },
    { key: 'notes', label: 'Notes' },
    { key: 'p2p', label: 'P2P' },
  ]

  const sevChips = ['critical', 'high', 'medium', 'low']
  const sevLabels = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' }

  return (
    <div className="flex flex-col h-full">
      {/* Filter toolbar */}
      <div className="flex items-center justify-between px-4 py-2 shrink-0"
           style={{ borderBottom: '1px solid var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold" style={{ color: 'var(--aegis-text)' }}>
            Event Log
          </span>
          <span className="text-[10px] px-1.5 py-0.5 rounded"
                style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
            {alerts.length}
          </span>
          {filterTabs.map(t => (
            <button key={t.key}
                    onClick={() => setTimelineFilter(t.key)}
                    className="text-[10px] px-2 py-1 rounded"
                    style={{
                      background: timelineFilter === t.key ? 'var(--aegis-accent)' : 'transparent',
                      color: timelineFilter === t.key ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                    }}>
              {t.label}
            </button>
          ))}
          {(timelineFilter === 'all' || timelineFilter === 'alerts') && sevChips.map(s => (
            <button key={s}
                    onClick={() => toggleSeverityFilter(s)}
                    className="text-[9px] px-1.5 py-0.5 rounded border"
                    style={{
                      borderColor: severityFilters.has(s) ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                      color: severityFilters.has(s) ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                      background: severityFilters.has(s) ? 'var(--aegis-bg3)' : 'transparent',
                    }}>
              {sevLabels[s]}
            </button>
          ))}
        </div>
        <button onClick={() => setPaused(!paused)}
                className="text-[10px] px-2 py-1 rounded"
                style={{ color: paused ? 'var(--aegis-warning)' : 'var(--aegis-muted)' }}>
          {paused ? 'Resume' : 'Pause'}
        </button>
      </div>

      {/* Event feed */}
      <div className="flex-1 overflow-auto min-h-0">
        <EventFeed />
      </div>

      {/* Note compose */}
      <NoteCompose />
    </div>
  )
}
