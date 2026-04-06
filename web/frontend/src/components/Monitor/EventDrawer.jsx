import { useUIStore } from '../../stores/uiStore'
import { useEventStore } from '../../stores/eventStore'
import { EventFeed } from '../Timeline/EventFeed'
import { NoteCompose } from '../Timeline/NoteCompose'
import { IconX } from '../Icons'
import { useState, useCallback } from 'react'

/**
 * Slide-up event drawer for Monitor mode.
 * Shows the event feed + note compose in a resizable panel.
 */
export function EventDrawer() {
  const setEventDrawerOpen = useUIStore(s => s.setEventDrawerOpen)
  const alerts = useEventStore(s => s.alerts)
  const timelineFilter = useEventStore(s => s.timelineFilter)
  const setTimelineFilter = useEventStore(s => s.setTimelineFilter)
  const severityFilters = useEventStore(s => s.severityFilters)
  const toggleSeverityFilter = useEventStore(s => s.toggleSeverityFilter)
  const paused = useEventStore(s => s.paused)
  const setPaused = useEventStore(s => s.setPaused)
  const selectedMacFilter = useEventStore(s => s.selectedMacFilter)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const [height, setHeight] = useState(350)

  const onDragStart = useCallback((e) => {
    e.preventDefault()
    const startY = e.clientY
    const startH = height
    const onMove = (ev) => setHeight(Math.min(600, Math.max(150, startH + (startY - ev.clientY))))
    const onUp = () => {
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mouseup', onUp)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    document.body.style.cursor = 'row-resize'
    document.body.style.userSelect = 'none'
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mouseup', onUp)
  }, [height])

  const tabs = [
    { key: 'all', label: 'All' },
    { key: 'alerts', label: 'Alerts' },
    { key: 'ai', label: 'AI' },
    { key: 'notes', label: 'Notes' },
  ]

  const sevChips = ['critical', 'high', 'medium', 'low']
  const sevLabels = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' }

  return (
    <div style={{ height: `${height}px`, borderTop: '2px solid var(--aegis-accent)', background: 'var(--aegis-bg2)' }}
         className="flex flex-col shrink-0 overflow-hidden">
      {/* Drag handle */}
      <div onMouseDown={onDragStart}
           className="h-1 cursor-row-resize shrink-0"
           style={{ background: 'var(--aegis-bg3)' }}
           onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-accent)'}
           onMouseLeave={e => e.currentTarget.style.background = 'var(--aegis-bg3)'} />

      {/* Header */}
      <div className="flex items-center justify-between px-3 py-1.5 shrink-0"
           style={{ borderBottom: '1px solid var(--aegis-border)' }}>
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold" style={{ color: 'var(--aegis-text)' }}>
            Event Log
          </span>
          <span className="text-[10px] px-1.5 py-0.5 rounded"
                style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
            {alerts.length}
          </span>
          {/* Filter tabs */}
          {tabs.map(t => (
            <button key={t.key}
                    onClick={() => setTimelineFilter(t.key)}
                    className="text-[10px] px-1.5 py-0.5 rounded"
                    style={{
                      background: timelineFilter === t.key ? 'var(--aegis-accent)' : 'transparent',
                      color: timelineFilter === t.key ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                    }}>
              {t.label}
            </button>
          ))}
          {/* Severity chips */}
          {(timelineFilter === 'all' || timelineFilter === 'alerts') && sevChips.map(s => (
            <button key={s}
                    onClick={() => toggleSeverityFilter(s)}
                    className="text-[9px] px-1 py-0.5 rounded border"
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
              style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}
              title="Clear MAC filter">
              MAC: {selectedMacFilter.slice(-8).toUpperCase()} ✕
            </button>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => setPaused(!paused)}
                  className="text-[10px] px-1.5 py-0.5 rounded"
                  style={{ color: paused ? 'var(--aegis-warning)' : 'var(--aegis-muted)' }}>
            {paused ? '▶ Resume' : '⏸ Pause'}
          </button>
          <button onClick={() => setEventDrawerOpen(false)}
                  className="p-0.5 rounded" style={{ color: 'var(--aegis-muted)' }}>
            <IconX size={14} />
          </button>
        </div>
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
