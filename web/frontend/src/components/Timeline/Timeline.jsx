import { useEventStore } from '../../stores/eventStore'
import { NoteCompose } from './NoteCompose'
import { EventFeed } from './EventFeed'
import { AgentChat } from './AgentChat'
import { AnalyticsCharts } from './AnalyticsCharts'
import { useState, useMemo } from 'react'

const FILTER_TABS = [
  { key: 'all', label: 'All' },
  { key: 'alerts', label: 'Alerts' },
  { key: 'ai', label: 'AI' },
  { key: 'notes', label: 'Notes' },
  { key: 'p2p', label: 'P2P' },
]

export function Timeline() {
  const panelCollapsed = useEventStore(s => s.panelCollapsed)
  const setPanelCollapsed = useEventStore(s => s.setPanelCollapsed)
  const timelineFilter = useEventStore(s => s.timelineFilter)
  const setTimelineFilter = useEventStore(s => s.setTimelineFilter)
  const selectedMacFilter = useEventStore(s => s.selectedMacFilter)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const alerts = useEventStore(s => s.alerts)
  const [agentOpen, setAgentOpen] = useState(false)
  const [chartsOpen, setChartsOpen] = useState(false)

  // Approximate events/min from alert count
  const eventsPerMin = useMemo(() => {
    if (alerts.length < 2) return 0
    const newest = new Date(alerts[0]?.timestamp).getTime()
    const oldest = new Date(alerts[alerts.length - 1]?.timestamp).getTime()
    const spanMin = (newest - oldest) / 60000
    return spanMin > 0 ? Math.round(alerts.length / spanMin) : 0
  }, [alerts])

  if (panelCollapsed) {
    return (
      <div className="flex flex-col items-center py-4 h-full"
           style={{ background: 'var(--aegis-bg2)', borderLeft: '1px solid var(--aegis-border)' }}>
        <button onClick={() => setPanelCollapsed(false)}
                className="text-xs px-1 py-2 rounded"
                style={{ color: 'var(--aegis-muted)', writingMode: 'vertical-rl' }}>
          ◀ Timeline
        </button>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-full" style={{ background: 'var(--aegis-bg2)', borderLeft: '1px solid var(--aegis-border)' }}>
      {/* Panel header */}
      <div className="flex items-center justify-between px-3 py-2 border-b shrink-0"
           style={{ borderColor: 'var(--aegis-border)' }}>
        <div className="flex items-center gap-2">
          <span className="font-semibold text-sm">Operations Timeline</span>
          <span className="text-[10px] px-1.5 py-0.5 rounded"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
            ~{eventsPerMin}/min
          </span>
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex items-center gap-1 px-3 py-1.5 border-b shrink-0"
           style={{ borderColor: 'var(--aegis-border)' }}>
        {FILTER_TABS.map(f => (
          <button key={f.key}
                  onClick={() => setTimelineFilter(f.key)}
                  className="px-2 py-0.5 text-[11px] rounded border font-medium"
                  style={{
                    background: timelineFilter === f.key ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    borderColor: timelineFilter === f.key ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    color: timelineFilter === f.key ? '#fff' : 'var(--aegis-muted)',
                  }}>
            {f.label}
          </button>
        ))}

        {/* Cross-filter indicator */}
        {selectedMacFilter && (
          <span className="ml-2 px-2 py-0.5 rounded text-[10px] font-medium flex items-center gap-1"
                style={{ background: 'var(--aegis-purple)', color: '#fff' }}>
            Filtering: {selectedMacFilter.length > 11 ? selectedMacFilter.slice(-8) : selectedMacFilter}
            <button onClick={() => setSelectedMacFilter(null)}
                    className="ml-0.5 font-bold hover:opacity-70">✕</button>
          </span>
        )}
      </div>

      {/* Note compose */}
      <NoteCompose />

      {/* Event feed (scrollable) */}
      <div className="flex-1 overflow-auto min-h-0">
        <EventFeed />
      </div>

      {/* Agent Chat (collapsible) */}
      <CollapsibleBottom title="Aegis Analyst" open={agentOpen} onToggle={() => setAgentOpen(!agentOpen)}>
        <AgentChat />
      </CollapsibleBottom>

      {/* Analytics Charts (collapsible) */}
      <CollapsibleBottom title="Analytics" open={chartsOpen} onToggle={() => setChartsOpen(!chartsOpen)}>
        <AnalyticsCharts />
      </CollapsibleBottom>
    </div>
  )
}

function CollapsibleBottom({ title, open, onToggle, children }) {
  return (
    <div className="border-t shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
      <button onClick={onToggle}
              className="w-full flex items-center justify-between px-3 py-1.5 text-xs font-medium"
              style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg3)' }}>
        <span>{title}</span>
        <span>{open ? '▾' : '▸'}</span>
      </button>
      {open && <div className="max-h-64 overflow-auto">{children}</div>}
    </div>
  )
}
