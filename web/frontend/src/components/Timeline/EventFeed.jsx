import { useMemo, useRef, useEffect, useState, useCallback } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { EventCard } from './EventCard'

function formatTimeBlock(ts) {
  if (!ts) return ''
  try {
    const d = new Date(ts)
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  } catch {
    return String(ts).slice(11, 16)
  }
}

export function EventFeed() {
  const getDeduplicatedTimeline = useEventStore(s => s.getDeduplicatedTimeline)
  const alerts = useEventStore(s => s.alerts)
  const notes = useEventStore(s => s.notes)
  const agentFindings = useEventStore(s => s.agentFindings)
  const p2pSessions = useEventStore(s => s.p2pSessions)
  const timelineFilter = useEventStore(s => s.timelineFilter)
  const selectedMacFilter = useEventStore(s => s.selectedMacFilter)
  const severityFilters = useEventStore(s => s.severityFilters)
  const paused = useEventStore(s => s.paused)
  const pausedSnapshot = useEventStore(s => s.pausedSnapshot)
  const autoScroll = useEventStore(s => s.autoScroll)
  const notesSearchQuery = useEventStore(s => s.notesSearchQuery)
  const notesTagFilter = useEventStore(s => s.notesTagFilter)

  const scrollRef = useRef(null)
  const wasAtTopRef = useRef(true)

  const items = useMemo(
    () => getDeduplicatedTimeline(),
    [getDeduplicatedTimeline, alerts, notes, agentFindings, p2pSessions, timelineFilter, selectedMacFilter, severityFilters, paused, pausedSnapshot, notesSearchQuery, notesTagFilter]
  )

  // Group items by time block (HH:MM) for sticky headers
  // NOTE: must be above the early return to keep hook count stable (React #310)
  const groupedByTime = useMemo(() => {
    const groups = []
    let currentBlock = null
    for (const item of items) {
      const block = formatTimeBlock(item.timestamp || item.sortTime)
      if (block !== currentBlock) {
        groups.push({ type: 'header', time: block })
        currentBlock = block
      }
      groups.push({ type: 'event', item })
    }
    return groups
  }, [items])

  // Auto-scroll to top when new events arrive (events are newest-first)
  useEffect(() => {
    if (autoScroll && !paused && scrollRef.current && wasAtTopRef.current) {
      scrollRef.current.scrollTop = 0
    }
  }, [items, autoScroll, paused])

  // Track scroll position
  const handleScroll = useCallback(() => {
    if (!scrollRef.current) return
    wasAtTopRef.current = scrollRef.current.scrollTop < 20
  }, [])

  if (items.length === 0) {
    return (
      <div ref={scrollRef} className="flex items-center justify-center h-full">
        <div className="text-center px-4">
          {paused ? (
            <>
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)"
                   strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="mx-auto mb-2">
                <rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>
              </svg>
              <div className="text-xs font-medium" style={{ color: 'var(--aegis-muted)' }}>
                Feed paused
              </div>
              <div className="text-[11px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
                Click Resume to see new events
              </div>
            </>
          ) : (
            <>
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent-text)"
                   strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="mx-auto mb-2"
                   style={{ animation: 'pulse 2s infinite' }}>
                <path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83M2 12h4"/>
              </svg>
              <div className="text-xs font-medium" style={{ color: 'var(--aegis-muted)' }}>
                {timelineFilter === 'ai' ? 'No AI analyses yet'
                  : timelineFilter === 'notes' ? 'No notes added yet'
                  : timelineFilter === 'p2p' ? 'No P2P sessions detected'
                  : timelineFilter === 'alerts' ? 'No alerts triggered'
                  : 'Waiting for events'}
              </div>
              <div className="text-[11px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
                {timelineFilter === 'ai' ? 'Enable Aegis Analyst to generate AI-powered findings'
                  : timelineFilter === 'notes' ? 'Use "+ Add note" to annotate observations'
                  : timelineFilter === 'p2p' ? 'Peer-to-peer sessions will appear when detected'
                  : timelineFilter === 'alerts' ? 'Alerts will appear when rule triggers fire'
                  : 'Alerts and detections will appear here as devices are analyzed'}
              </div>
            </>
          )}
        </div>
      </div>
    )
  }

  return (
    <div ref={scrollRef} className="h-full overflow-auto" onScroll={handleScroll}>
      <div className="divide-y" style={{ borderColor: 'var(--aegis-border)' }}>
        {groupedByTime.map((entry, i) => {
          if (entry.type === 'header') {
            return (
              <div key={`hdr-${entry.time}-${i}`}
                   className="sticky top-0 z-10 px-3 py-1 text-[10px] font-bold uppercase tracking-wider"
                   style={{
                     background: 'var(--aegis-bg2)',
                     color: 'var(--aegis-muted)',
                     borderBottom: '1px solid var(--aegis-border)',
                   }}>
                {entry.time}
              </div>
            )
          }
          const item = entry.item
          return (
            <GroupedEventCard
              key={`${item.eventType}-${item.timestamp}-${i}`}
              event={item}
            />
          )
        })}
      </div>
    </div>
  )
}

function GroupedEventCard({ event }) {
  const [expanded, setExpanded] = useState(false)
  const groupCount = event._groupCount || 0

  if (groupCount <= 1) {
    return <EventCard event={event} />
  }

  // Grouped alert — show count badge with type summary
  const totalCount = groupCount + 1
  return (
    <div>
      <div className="relative">
        <EventCard event={event} />
        {/* Group badge overlay — shows total count */}
        <button
          onClick={(e) => { e.stopPropagation(); setExpanded(!expanded) }}
          className="absolute top-1.5 right-2 flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-bold cursor-pointer"
          style={{
            background: totalCount > 10 ? 'var(--aegis-danger)' : 'var(--aegis-bg)',
            border: `1px solid ${totalCount > 10 ? 'var(--aegis-danger)' : 'var(--aegis-border)'}`,
            color: totalCount > 10 ? '#fff' : 'var(--aegis-muted)',
          }}
          title={expanded ? 'Collapse duplicates' : `Show ${totalCount} similar alerts`}>
          x{totalCount} {expanded ? '▴' : '▾'}
        </button>
      </div>
      {expanded && event._grouped && (
        <div style={{ borderLeft: '3px solid var(--aegis-border)', marginLeft: '8px' }}>
          {event._grouped.slice(1, 6).map((sub, j) => (
            <EventCard key={`sub-${j}`} event={sub} />
          ))}
          {event._grouped.length > 6 && (
            <div className="px-3 py-1 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              +{event._grouped.length - 6} more (oldest omitted)
            </div>
          )}
        </div>
      )}
    </div>
  )
}
