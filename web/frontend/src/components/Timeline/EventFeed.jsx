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
          <div className="text-2xl mb-2" style={{ opacity: 0.2 }}>
            {paused ? '‖' : '≡'}
          </div>
          <div className="text-xs font-medium" style={{ color: 'var(--aegis-muted)' }}>
            {paused ? 'Feed paused' : 'No events yet'}
          </div>
          <div className="text-[10px] mt-1" style={{ color: 'var(--aegis-border)' }}>
            {paused ? 'Click Resume to see new events' : 'Alerts, notes, and detections will appear here'}
          </div>
          {!paused && (
            <div className="mt-3 space-y-2 w-48 mx-auto">
              {[1, 2, 3].map(i => (
                <div key={i} className="skeleton" style={{ height: 12, opacity: 0.4 - i * 0.1 }} />
              ))}
            </div>
          )}
        </div>
      </div>
    )
  }

  // Group items by time block (HH:MM) for sticky headers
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

  // This is a grouped alert — show count badge and expand/collapse
  return (
    <div>
      <div className="relative">
        <EventCard event={event} />
        {/* Group badge overlay */}
        <button
          onClick={(e) => { e.stopPropagation(); setExpanded(!expanded) }}
          className="absolute top-1.5 right-2 px-1.5 py-0.5 rounded text-[9px] font-bold cursor-pointer"
          style={{
            background: 'var(--aegis-bg)',
            border: '1px solid var(--aegis-border)',
            color: 'var(--aegis-muted)',
          }}
          title={expanded ? 'Collapse duplicates' : `Show ${groupCount} similar alerts`}>
          ×{groupCount + 1} {expanded ? '▴' : '▾'}
        </button>
      </div>
      {expanded && event._grouped && (
        <div style={{ borderLeft: '3px solid var(--aegis-border)', marginLeft: '8px' }}>
          {event._grouped.slice(1).map((sub, j) => (
            <EventCard key={`sub-${j}`} event={sub} />
          ))}
        </div>
      )}
    </div>
  )
}
