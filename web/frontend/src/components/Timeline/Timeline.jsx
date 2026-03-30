import { useEventStore } from '../../stores/eventStore'
import { IconX } from '../Icons'
import { NoteCompose } from './NoteCompose'
import { EventFeed } from './EventFeed'
import { AgentChat } from './AgentChat'
import { AnalyticsCharts } from './AnalyticsCharts'
import { ResizableSection } from '../ResizableSection'
import { useState, useMemo, memo } from 'react'

const FILTER_TABS = [
  { key: 'all', label: 'All' },
  { key: 'alerts', label: 'Alerts' },
  { key: 'ai', label: 'AI' },
  { key: 'notes', label: 'Notes' },
  { key: 'p2p', label: 'P2P' },
]

const SEVERITY_CHIPS = [
  { key: 'CRITICAL', label: 'CRIT', color: 'var(--aegis-danger)' },
  { key: 'HIGH', label: 'HIGH', color: 'var(--aegis-risk-med-high)' },
  { key: 'MEDIUM', label: 'MED', color: 'var(--aegis-warning)' },
  { key: 'LOW', label: 'LOW', color: 'var(--aegis-muted)' },
]

// Tiny inline SVG sparkline showing alert rate over last 10 minutes (20 bins of 30s each)
const AlertRateSparkline = memo(function AlertRateSparkline({ alerts }) {
  const bins = useMemo(() => {
    const now = Date.now()
    const BINS = 20
    const BIN_MS = 30000 // 30 seconds per bin
    const counts = new Array(BINS).fill(0)
    if (!alerts || alerts.length === 0) return counts
    for (const a of alerts) {
      try {
        const t = new Date(a.timestamp).getTime()
        if (isNaN(t)) continue
        const age = now - t
        if (age < 0 || age > BINS * BIN_MS) continue
        const idx = Math.min(BINS - 1, Math.floor(age / BIN_MS))
        counts[BINS - 1 - idx]++ // newest on the right
      } catch { /* skip malformed */ }
    }
    return counts
  }, [alerts])

  const max = Math.max(1, ...bins)
  const w = 60, h = 16
  const barW = w / bins.length
  return (
    <svg width={w} height={h} style={{ display: 'block' }}>
      {bins.map((c, i) => {
        const barH = (c / max) * h
        return (
          <rect key={i} x={i * barW} y={h - barH} width={barW - 0.5} height={barH}
                fill={c > max * 0.8 ? 'var(--aegis-danger)' : 'var(--aegis-accent)'}
                opacity={0.7} />
        )
      })}
    </svg>
  )
})

export function Timeline() {
  const panelCollapsed = useEventStore(s => s.panelCollapsed)
  const setPanelCollapsed = useEventStore(s => s.setPanelCollapsed)
  const timelineFilter = useEventStore(s => s.timelineFilter)
  const setTimelineFilter = useEventStore(s => s.setTimelineFilter)
  const selectedMacFilter = useEventStore(s => s.selectedMacFilter)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const alerts = useEventStore(s => s.alerts)
  const paused = useEventStore(s => s.paused)
  const setPaused = useEventStore(s => s.setPaused)
  const newEventCount = useEventStore(s => s.newEventCount)
  const severityFilters = useEventStore(s => s.severityFilters)
  const toggleSeverityFilter = useEventStore(s => s.toggleSeverityFilter)
  const autoScroll = useEventStore(s => s.autoScroll)
  const setAutoScroll = useEventStore(s => s.setAutoScroll)
  const notesSearchQuery = useEventStore(s => s.notesSearchQuery)
  const setNotesSearchQuery = useEventStore(s => s.setNotesSearchQuery)
  const notesTagFilter = useEventStore(s => s.notesTagFilter)
  const setNotesTagFilter = useEventStore(s => s.setNotesTagFilter)
  const [agentOpen, setAgentOpen] = useState(false)
  const [chartsOpen, setChartsOpen] = useState(false)

  // Approximate events/min from alert count, with fallback to total
  const eventRateLabel = useMemo(() => {
    try {
      if (!alerts || alerts.length === 0) return '0'
      if (alerts.length < 2) return `${alerts.length}`
      const newest = new Date(alerts[0]?.timestamp)
      const oldest = new Date(alerts[alerts.length - 1]?.timestamp)
      const newestMs = newest.getTime()
      const oldestMs = oldest.getTime()
      if (isNaN(newestMs) || isNaN(oldestMs)) return `${alerts.length} total`
      const spanMin = (newestMs - oldestMs) / 60000
      const rate = spanMin > 0 ? Math.round(alerts.length / spanMin) : 0
      if (rate > 0) return `~${rate}/min`
      return `${alerts.length} total`
    } catch {
      return `${alerts?.length || 0} total`
    }
  }, [alerts])

  if (panelCollapsed) {
    return (
      <div className="flex flex-col items-center py-4 h-full"
           style={{ background: 'var(--aegis-bg2)', borderLeft: '1px solid var(--aegis-border)' }}>
        <button onClick={() => setPanelCollapsed(false)}
                className="text-xs px-1 py-2 rounded"
                style={{ color: 'var(--aegis-muted)', writingMode: 'vertical-rl' }}>
          ◀ Event Log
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
          <span className="font-semibold text-sm">Event Log</span>
          <span className="text-[10px] px-1.5 py-0.5 rounded"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
            {eventRateLabel}
          </span>
          <AlertRateSparkline alerts={alerts} />
        </div>
        <div className="flex items-center gap-1.5">
          {/* Auto-scroll toggle */}
          <button onClick={() => setAutoScroll(!autoScroll)}
                  className="px-1.5 py-0.5 rounded border text-[10px] font-medium"
                  title={autoScroll ? 'Auto-scroll ON' : 'Auto-scroll OFF'}
                  style={{
                    background: autoScroll ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    borderColor: autoScroll ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    color: autoScroll ? '#fff' : 'var(--aegis-muted)',
                  }}>
            ↓
          </button>
          {/* Pause/Resume */}
          <button onClick={() => setPaused(!paused)}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium flex items-center gap-1"
                  style={{
                    background: paused ? 'var(--aegis-warning)' : 'var(--aegis-bg)',
                    borderColor: paused ? 'var(--aegis-warning)' : 'var(--aegis-border)',
                    color: paused ? '#000' : 'var(--aegis-muted)',
                  }}
                  aria-label={paused ? 'Resume event feed' : 'Pause event feed'}>
            {paused ? '▶ Resume' : '‖ Pause'}
            {paused && newEventCount > 0 && (
              <span className="px-1 rounded-full text-[9px] font-bold"
                    style={{ background: 'var(--aegis-danger)', color: '#fff' }}>
                +{newEventCount}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex items-center gap-1 px-3 py-1.5 border-b shrink-0 flex-wrap"
           style={{ borderColor: 'var(--aegis-border)' }}
           role="tablist">
        {FILTER_TABS.map(f => (
          <button key={f.key}
                  onClick={() => setTimelineFilter(f.key)}
                  className="px-2 py-0.5 text-[11px] rounded border font-medium"
                  style={{
                    background: timelineFilter === f.key ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    borderColor: timelineFilter === f.key ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    color: timelineFilter === f.key ? '#fff' : 'var(--aegis-muted)',
                  }}
                  role="tab"
                  aria-selected={timelineFilter === f.key}>
            {f.label}
          </button>
        ))}

        {/* Severity filter chips — visible on all tabs, disabled on non-alert tabs */}
        {(() => {
          const sevEnabled = timelineFilter === 'all' || timelineFilter === 'alerts'
          return (
            <>
              <span className="text-[9px] ml-1" style={{ color: 'var(--aegis-border)' }}>│</span>
              {SEVERITY_CHIPS.map(s => {
                const isActive = sevEnabled && severityFilters.has(s.key)
                return (
                  <button key={s.key}
                          onClick={() => sevEnabled && toggleSeverityFilter(s.key)}
                          className="px-1.5 py-0.5 text-[9px] rounded border font-bold"
                          style={{
                            background: isActive ? s.color : 'var(--aegis-bg)',
                            borderColor: isActive ? s.color : 'var(--aegis-border)',
                            color: isActive ? '#fff' : 'var(--aegis-muted)',
                            opacity: sevEnabled ? 1 : 0.35,
                            cursor: sevEnabled ? 'pointer' : 'default',
                          }}
                          aria-pressed={isActive}
                          aria-disabled={!sevEnabled}
                          title={sevEnabled ? '' : 'Severity filters apply to All and Alerts views'}>
                    {s.label}
                  </button>
                )
              })}
            </>
          )
        })()}

        {/* Cross-filter indicator */}
        {selectedMacFilter && (
          <span className="ml-2 px-2 py-0.5 rounded text-[10px] font-medium flex items-center gap-1"
                style={{ background: 'var(--aegis-purple)', color: '#fff' }}>
            Filtering: {selectedMacFilter.length > 11 ? selectedMacFilter.slice(-8) : selectedMacFilter}
            <button onClick={() => setSelectedMacFilter(null)}
                    className="ml-0.5 font-bold hover:opacity-70"
                    aria-label="Clear MAC filter">
              <IconX size={12} />
            </button>
          </span>
        )}
      </div>

      {/* Notes search bar + tag filter — only when Notes tab active */}
      {timelineFilter === 'notes' && (
        <div className="px-3 py-1.5 border-b shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
          <div className="relative">
            <input
              type="text"
              value={notesSearchQuery}
              onChange={e => setNotesSearchQuery(e.target.value)}
              placeholder="Search notes..."
              className="w-full px-2 py-1 text-xs rounded border outline-none pr-6"
              style={{
                background: 'var(--aegis-bg)',
                borderColor: 'var(--aegis-border)',
                color: 'var(--aegis-text)',
              }}
            />
            {notesSearchQuery && (
              <button
                onClick={() => setNotesSearchQuery('')}
                className="absolute right-1.5 top-1/2 -translate-y-1/2 text-[10px] font-bold"
                style={{ color: 'var(--aegis-muted)' }}>
                <IconX size={12} />
              </button>
            )}
          </div>
          {/* Tag filter chips */}
          <div className="flex items-center gap-1 mt-1.5">
            {['observation', 'threat', 'action', 'follow-up'].map(t => (
              <button
                key={t}
                onClick={() => setNotesTagFilter(notesTagFilter === t ? '' : t)}
                className="px-1.5 py-0.5 rounded text-[9px] font-medium cursor-pointer"
                style={{
                  background: notesTagFilter === t ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                  color: notesTagFilter === t ? '#fff' : 'var(--aegis-muted)',
                  border: `1px solid ${notesTagFilter === t ? 'transparent' : 'var(--aegis-border)'}`,
                }}>
                {t}
              </button>
            ))}
            {notesTagFilter && (
              <button
                onClick={() => setNotesTagFilter('')}
                className="text-[9px] font-bold cursor-pointer flex items-center gap-0.5"
                style={{ color: 'var(--aegis-muted)' }}>
                <IconX size={10} />
                clear
              </button>
            )}
          </div>
        </div>
      )}

      {/* Note compose */}
      <NoteCompose />

      {/* Event feed (scrollable) */}
      <div className="flex-1 overflow-auto min-h-0">
        <EventFeed />
      </div>

      {/* Agent Chat (collapsible + resizable) */}
      <ResizableSection title="Aegis Analyst" open={agentOpen} onToggle={() => setAgentOpen(!agentOpen)}
                        defaultHeight={200} minHeight={80} maxHeight={500}>
        <AgentChat />
      </ResizableSection>

      {/* Analytics Charts (collapsible + resizable) */}
      <ResizableSection title="Analytics" open={chartsOpen} onToggle={() => setChartsOpen(!chartsOpen)}
                        defaultHeight={250} minHeight={100} maxHeight={600}>
        <AnalyticsCharts />
      </ResizableSection>
    </div>
  )
}
