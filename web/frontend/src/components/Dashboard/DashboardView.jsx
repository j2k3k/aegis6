import { useMemo, lazy, Suspense } from 'react'
import { useUIStore, DASHBOARD_TABS } from '../../stores/uiStore'
import { EventFeed } from '../Timeline/EventFeed'
import { NoteCompose } from '../Timeline/NoteCompose'
import { InvestigationsTab } from './InvestigationsTab'
import { SystemView } from '../Settings/SystemView'
import { ServiceHealth } from '../Settings/ServiceHealth'
import { ErrorBoundary } from '../ErrorBoundary'
import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { useSystemStore } from '../../stores/systemStore'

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
    case 'health':
      return <svg {...props}><path d="M22 12h-4l-3 9L9 3l-3 9H2" /></svg>
    case 'inventory':
      return <svg {...props}><rect x="2" y="7" width="20" height="14" rx="2" ry="2" /><path d="M16 7V3a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v4" /><path d="M2 12h20" /></svg>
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
  { key: DASHBOARD_TABS.HEALTH, label: 'Health' },
  { key: DASHBOARD_TABS.INVENTORY, label: 'Inventory' },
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

        {tab === DASHBOARD_TABS.HEALTH && (
          <ErrorBoundary name="Health">
            <HealthTabContent />
          </ErrorBoundary>
        )}

        {tab === DASHBOARD_TABS.INVENTORY && (
          <ErrorBoundary name="Inventory">
            <InventoryTabContent />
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
  const selectedMacFilter = useEventStore(s => s.selectedMacFilter)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const selectedAlertKeys = useEventStore(s => s.selectedAlertKeys)
  const selectAllAlerts = useEventStore(s => s.selectAllAlerts)
  const selectNoneAlerts = useEventStore(s => s.selectNoneAlerts)
  const markSelectedReviewed = useEventStore(s => s.markSelectedReviewed)
  const markSelectedUnreviewed = useEventStore(s => s.markSelectedUnreviewed)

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
          {selectedMacFilter && (
            <button
              onClick={() => setSelectedMacFilter(null)}
              className="text-[10px] px-2 py-0.5 rounded flex items-center gap-1"
              style={{
                background: 'var(--aegis-accent)',
                color: 'var(--aegis-on-color)',
              }}
              title="Clear MAC filter">
              MAC: {selectedMacFilter.slice(-8).toUpperCase()} ✕
            </button>
          )}
        </div>
        <button onClick={() => setPaused(!paused)}
                className="text-[10px] px-2 py-1 rounded"
                style={{ color: paused ? 'var(--aegis-warning)' : 'var(--aegis-muted)' }}>
          {paused ? 'Resume' : 'Pause'}
        </button>
      </div>

      {/* Bulk action bar — visible when alerts are selected */}
      {selectedAlertKeys.size > 0 && (
        <div className="flex items-center gap-2 px-4 py-1.5 shrink-0 text-[10px]"
             style={{ background: 'var(--aegis-bg3)', borderBottom: '1px solid var(--aegis-border)' }}>
          <span style={{ color: 'var(--aegis-text)', fontWeight: 600 }}>
            {selectedAlertKeys.size} selected
          </span>
          <button onClick={selectAllAlerts}
                  className="px-2 py-0.5 rounded" style={{ color: 'var(--aegis-accent-text)' }}>
            Select all
          </button>
          <button onClick={selectNoneAlerts}
                  className="px-2 py-0.5 rounded" style={{ color: 'var(--aegis-muted)' }}>
            Select none
          </button>
          <span style={{ color: 'var(--aegis-border)' }}>|</span>
          <button onClick={markSelectedReviewed}
                  className="px-2 py-0.5 rounded" style={{ color: 'var(--aegis-success)' }}>
            Mark reviewed
          </button>
          <button onClick={markSelectedUnreviewed}
                  className="px-2 py-0.5 rounded" style={{ color: 'var(--aegis-warning)' }}>
            Mark unreviewed
          </button>
        </div>
      )}

      {/* Event feed */}
      <div className="flex-1 overflow-auto min-h-0">
        <EventFeed />
      </div>

      {/* Note compose */}
      <NoteCompose />
    </div>
  )
}

/**
 * Health tab — environment overview with service status and key metrics.
 */
function HealthTabContent() {
  const status = useSystemStore(s => s.status)
  const connected = useSystemStore(s => s.connected)
  const alerts = useEventStore(s => s.alerts)

  const gpsFix = status?.gps?.fix ?? false
  const gpsFixType = status?.gps?.fix_type ?? 'none'

  const stats = [
    { label: 'Uptime', value: status?.uptime || '--', color: 'var(--aegis-text)' },
    { label: 'WiFi Devices', value: status?.wifi_count ?? 0, color: 'var(--aegis-accent-text)' },
    { label: 'BLE Devices', value: status?.ble_count ?? 0, color: 'var(--aegis-accent-text)' },
    { label: 'Attack Chains', value: status?.chain_count ?? 0, color: (status?.chain_count ?? 0) > 0 ? 'var(--aegis-danger)' : 'var(--aegis-text)' },
    { label: 'Active Alerts', value: alerts.length, color: alerts.length > 0 ? 'var(--aegis-warning)' : 'var(--aegis-success)' },
    { label: 'Rules Triggered', value: status?.rules_triggered ?? 0, color: 'var(--aegis-text)' },
  ]

  const indicators = [
    { label: 'SSE', active: connected },
    { label: 'Monitor', active: status?.monitor_mode ?? false },
    { label: 'BLE', active: status?.ble_active ?? false },
    { label: 'GPS', active: gpsFix, detail: gpsFix ? gpsFixType : 'no fix' },
    { label: 'PCAP', active: status?.pcap_active ?? false },
    { label: 'Countermeasures', active: status?.countermeasures ?? false },
  ]

  return (
    <div className="p-4 space-y-4">
      <div className="text-xs font-bold uppercase tracking-wider mb-2" style={{ color: 'var(--aegis-muted)' }}>
        Environment Health
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-3 gap-3">
        {stats.map(s => (
          <div key={s.label} className="rounded-lg border p-3"
               style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
            <div className="text-[10px] uppercase tracking-wider mb-1" style={{ color: 'var(--aegis-muted)' }}>
              {s.label}
            </div>
            <div className="text-xl font-bold" style={{ color: s.color }}>
              {s.value}
            </div>
          </div>
        ))}
      </div>

      {/* Status indicators */}
      <div className="rounded-lg border p-3" style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
        <div className="text-[10px] uppercase tracking-wider mb-2" style={{ color: 'var(--aegis-muted)' }}>
          Subsystem Status
        </div>
        <div className="grid grid-cols-3 gap-2">
          {indicators.map(ind => (
            <div key={ind.label} className="flex items-center gap-2 text-xs">
              <span style={{
                width: 8, height: 8, borderRadius: '50%',
                background: ind.active ? 'var(--aegis-success)' : 'var(--aegis-border)',
                display: 'inline-block',
              }} />
              <span style={{ color: ind.active ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}>
                {ind.label}
                {ind.detail && <span className="text-[10px] ml-1" style={{ color: 'var(--aegis-muted)' }}>({ind.detail})</span>}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Service health grid */}
      <div className="rounded-lg border" style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border)' }}>
        <div className="text-[10px] uppercase tracking-wider px-3 pt-3 mb-1" style={{ color: 'var(--aegis-muted)' }}>
          Services
        </div>
        <ServiceHealth />
      </div>
    </div>
  )
}

/**
 * Inventory tab — full list of all WiFi and BLE devices in the environment.
 */
function InventoryTabContent() {
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  const allDevices = useMemo(() => {
    const wifi = wifiDevices.map(d => ({ ...d, type: 'WiFi' }))
    const ble = bleDevices.map(d => ({ ...d, type: 'BLE' }))
    return [...wifi, ...ble].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))
  }, [wifiDevices, bleDevices])

  return (
    <div className="p-4">
      <div className="flex items-center justify-between mb-3">
        <div className="text-xs font-bold uppercase tracking-wider" style={{ color: 'var(--aegis-muted)' }}>
          Environment Inventory
        </div>
        <span className="text-[10px] px-2 py-0.5 rounded"
              style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-text)' }}>
          {wifiDevices.length} WiFi · {bleDevices.length} BLE · {allDevices.length} total
        </span>
      </div>
      <div className="rounded-lg border overflow-hidden" style={{ borderColor: 'var(--aegis-border)' }}>
        <table className="w-full text-xs" style={{ borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ background: 'var(--aegis-bg2)', borderBottom: '1px solid var(--aegis-border)' }}>
              <th className="text-left px-3 py-2 font-semibold" style={{ color: 'var(--aegis-muted)' }}>Type</th>
              <th className="text-left px-3 py-2 font-semibold" style={{ color: 'var(--aegis-muted)' }}>MAC</th>
              <th className="text-left px-3 py-2 font-semibold" style={{ color: 'var(--aegis-muted)' }}>Vendor</th>
              <th className="text-left px-3 py-2 font-semibold" style={{ color: 'var(--aegis-muted)' }}>SSID</th>
              <th className="text-left px-3 py-2 font-semibold" style={{ color: 'var(--aegis-muted)' }}>Risk</th>
              <th className="text-left px-3 py-2 font-semibold" style={{ color: 'var(--aegis-muted)' }}>Signal</th>
            </tr>
          </thead>
          <tbody>
            {allDevices.map((d, i) => (
              <tr key={d.mac || d.bssid || i}
                  className="cursor-pointer"
                  style={{ borderBottom: '1px solid var(--aegis-border)', background: 'var(--aegis-bg)' }}
                  onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg2)'}
                  onMouseLeave={e => e.currentTarget.style.background = 'var(--aegis-bg)'}
                  onClick={() => enterInvestigate('device', d.mac || d.bssid)}>
                <td className="px-3 py-1.5">
                  <span className="text-[9px] px-1 py-0.5 rounded font-bold"
                        style={{
                          background: d.type === 'WiFi' ? 'var(--aegis-accent-bg)' : 'color-mix(in srgb, var(--aegis-info) 20%, transparent)',
                          color: d.type === 'WiFi' ? 'var(--aegis-accent-text)' : 'var(--aegis-info)',
                        }}>
                    {d.type}
                  </span>
                </td>
                <td className="px-3 py-1.5 font-mono text-[10px]" style={{ color: 'var(--aegis-text)' }}>
                  {(d.mac || d.bssid || '').toUpperCase()}
                </td>
                <td className="px-3 py-1.5" style={{ color: 'var(--aegis-text)' }}>
                  {d.vendor || '-'}
                </td>
                <td className="px-3 py-1.5" style={{ color: d.ssid ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}>
                  {d.ssid || '-'}
                </td>
                <td className="px-3 py-1.5">
                  <span style={{
                    color: (d.risk_score || 0) >= 70 ? 'var(--aegis-danger)' :
                           (d.risk_score || 0) >= 40 ? 'var(--aegis-warning)' : 'var(--aegis-success)',
                    fontWeight: 600,
                  }}>
                    {d.risk_score ?? 0}
                  </span>
                </td>
                <td className="px-3 py-1.5" style={{ color: 'var(--aegis-muted)' }}>
                  {d.signal_dbm ? `${d.signal_dbm} dBm` : '-'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {allDevices.length === 0 && (
          <div className="px-4 py-6 text-center text-xs" style={{ color: 'var(--aegis-muted)' }}>
            No devices detected yet
          </div>
        )}
      </div>
    </div>
  )
}
