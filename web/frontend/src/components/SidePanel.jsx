import { useEffect, useRef } from 'react'
import { useUIStore } from '../stores/uiStore'
import { useEventStore } from '../stores/eventStore'
import { NoteCompose } from './Timeline/NoteCompose'
import { AgentChat } from './Timeline/AgentChat'
import { formatRelativeTime } from '../utils/formatTime'

const TAG_COLORS = {
  observation: 'var(--aegis-accent)',
  threat: 'var(--aegis-danger)',
  action: 'var(--aegis-warning)',
  'follow-up': 'var(--aegis-success)',
}

/** Floating toggle buttons on right edge — Notes & AI Analyst */
export function SidePanelToggles() {
  const notesPanelOpen = useUIStore(s => s.notesPanelOpen)
  const agentPanelOpen = useUIStore(s => s.agentPanelOpen)
  const toggleNotes = useUIStore(s => s.toggleNotesPanel)
  const toggleAgent = useUIStore(s => s.toggleAgentPanel)

  return (
    <div className="side-toggle-bar">
      <button
        className={`side-toggle-btn${notesPanelOpen ? ' side-toggle-btn--active' : ''}`}
        onClick={toggleNotes}
        title="Notes"
        aria-label="Toggle notes panel"
      >
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 20h9" /><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
        </svg>
      </button>
      <button
        className={`side-toggle-btn${agentPanelOpen ? ' side-toggle-btn--active' : ''}`}
        onClick={toggleAgent}
        title="AI Analyst"
        aria-label="Toggle AI analyst panel"
      >
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 8V4H8" /><rect width="16" height="12" x="4" y="8" rx="2" />
          <path d="M2 14h2" /><path d="M20 14h2" /><path d="M15 13v2" /><path d="M9 13v2" />
        </svg>
      </button>
    </div>
  )
}

/** Slide-out Notes panel — shows existing notes + compose form */
export function NotesPanel() {
  const open = useUIStore(s => s.notesPanelOpen)
  const close = useUIStore(s => s.setNotesPanelOpen)
  const notes = useEventStore(s => s.notes)
  const ref = useRef(null)

  useEffect(() => {
    if (!open) return
    const handler = (e) => { if (e.key === 'Escape') close(false) }
    document.addEventListener('keydown', handler)
    return () => document.removeEventListener('keydown', handler)
  }, [open, close])

  if (!open) return null

  // Sort notes newest first
  const sorted = [...notes].sort((a, b) => {
    const ta = new Date(a.timestamp || 0).getTime()
    const tb = new Date(b.timestamp || 0).getTime()
    return tb - ta
  })

  return (
    <div className="side-panel-overlay" ref={ref}>
      <div className="side-panel-header">
        <span>Notes ({notes.length})</span>
        <button onClick={() => close(false)}
                style={{ background: 'none', border: 'none', color: 'var(--aegis-muted)', cursor: 'pointer' }}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M18 6 6 18" /><path d="M6 6l12 12" />
          </svg>
        </button>
      </div>

      {/* Compose new note at top */}
      <div style={{ borderBottom: '1px solid var(--aegis-border)' }}>
        <NoteCompose />
      </div>

      {/* Existing notes list */}
      <div className="side-panel-body">
        {sorted.length === 0 ? (
          <div className="px-4 py-8 text-center text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
            No notes yet. Add one above.
          </div>
        ) : (
          sorted.map((note, i) => (
            <div key={i} className="px-4 py-3 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
              <div className="flex items-center gap-2 mb-1">
                {note.operator && (
                  <span className="text-[10px] font-bold" style={{ color: 'var(--aegis-success)' }}>
                    {note.operator}
                  </span>
                )}
                {note.tag && (
                  <span className="px-1 py-0.5 rounded text-[9px] font-medium"
                        style={{ background: TAG_COLORS[note.tag] || 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
                    {note.tag}
                  </span>
                )}
                {note.timestamp && (
                  <span className="text-[10px]" style={{ color: 'var(--aegis-muted)', marginLeft: 'auto' }}>
                    {formatRelativeTime(note.timestamp)}
                  </span>
                )}
              </div>
              <div className="text-xs" style={{ color: 'var(--aegis-text)', lineHeight: 1.4 }}>
                {note.note || note.text || note.content || ''}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}

/** Slide-out AI Analyst panel */
export function AgentPanel() {
  const open = useUIStore(s => s.agentPanelOpen)
  const close = useUIStore(s => s.setAgentPanelOpen)
  const ref = useRef(null)

  useEffect(() => {
    if (!open) return
    const handler = (e) => { if (e.key === 'Escape') close(false) }
    document.addEventListener('keydown', handler)
    return () => document.removeEventListener('keydown', handler)
  }, [open, close])

  if (!open) return null

  return (
    <div className="side-panel-overlay" ref={ref}>
      <div className="side-panel-header">
        <span>AI Analyst</span>
        <button onClick={() => close(false)}
                style={{ background: 'none', border: 'none', color: 'var(--aegis-muted)', cursor: 'pointer' }}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M18 6 6 18" /><path d="M6 6l12 12" />
          </svg>
        </button>
      </div>
      <div className="side-panel-body" style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
        <AgentChat />
      </div>
    </div>
  )
}
