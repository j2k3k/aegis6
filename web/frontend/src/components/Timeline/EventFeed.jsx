import { useMemo } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { EventCard } from './EventCard'

export function EventFeed() {
  const getTimeline = useEventStore(s => s.getTimeline)
  const alerts = useEventStore(s => s.alerts)
  const notes = useEventStore(s => s.notes)
  const agentFindings = useEventStore(s => s.agentFindings)
  const p2pSessions = useEventStore(s => s.p2pSessions)
  const timelineFilter = useEventStore(s => s.timelineFilter)
  const selectedMacFilter = useEventStore(s => s.selectedMacFilter)
  const items = useMemo(() => getTimeline(), [getTimeline, alerts, notes, agentFindings, p2pSessions, timelineFilter, selectedMacFilter])

  if (items.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-xs"
           style={{ color: 'var(--aegis-muted)' }}>
        No events yet — waiting for data...
      </div>
    )
  }

  return (
    <div className="divide-y" style={{ borderColor: 'var(--aegis-border)' }}>
      {items.map((item, i) => (
        <EventCard key={`${item.eventType}-${item.timestamp}-${i}`} event={item} />
      ))}
    </div>
  )
}
