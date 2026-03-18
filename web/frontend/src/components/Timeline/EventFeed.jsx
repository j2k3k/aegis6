import { useMemo } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { EventCard } from './EventCard'

export function EventFeed() {
  const getTimeline = useEventStore(s => s.getTimeline)
  const items = useMemo(() => getTimeline(), [getTimeline])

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
