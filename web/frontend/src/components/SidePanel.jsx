import { useEffect, useRef, useCallback, useState } from 'react'
import { useUIStore } from '../stores/uiStore'
import { useEventStore } from '../stores/eventStore'
import { NoteCompose } from './Timeline/NoteCompose'
import { AgentChat } from './Timeline/AgentChat'
import { deleteNote, restoreNote } from '../hooks/useNoteActions'
import { createInvestigation, addItemToInvestigation } from '../hooks/useInvestigationActions'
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

/** Single note row with delete + investigation link */
function NoteRow({ note, investigations }) {
  const [deleted, setDeleted] = useState(false)
  const [showInvPicker, setShowInvPicker] = useState(false)

  const handleDelete = useCallback(async () => {
    const ok = await deleteNote(note.id)
    if (ok) setDeleted(true)
  }, [note.id])

  const handleRestore = useCallback(async () => {
    const ok = await restoreNote(note.id)
    if (ok) setDeleted(false)
  }, [note.id])

  if (deleted) {
    return (
      <div className="px-4 py-2 border-b flex items-center gap-2 text-[11px]"
           style={{ borderColor: 'var(--aegis-border)', opacity: 0.6 }}>
        <span style={{ color: 'var(--aegis-muted)', fontStyle: 'italic' }}>Note deleted</span>
        <button onClick={handleRestore}
                className="px-2 py-0.5 rounded text-[10px] font-medium"
                style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
          Undo
        </button>
      </div>
    )
  }

  const openInvs = investigations.filter(i => i.status !== 'closed')
  const linkedInv = note.investigation_id
    ? investigations.find(i => i.id === note.investigation_id)
    : null

  return (
    <div className="px-4 py-3 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
      {/* Title */}
      {note.title && (
        <div className="text-xs font-semibold mb-1" style={{ color: 'var(--aegis-text)' }}>
          {note.title}
        </div>
      )}
      {/* Meta row: operator, tag, investigation link, time, delete */}
      <div className="flex items-center gap-2 mb-1 flex-wrap">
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
        {linkedInv && (
          <span className="px-1 py-0.5 rounded text-[9px] font-medium"
                style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-accent)', border: '1px solid var(--aegis-accent)' }}>
            {linkedInv.title}
          </span>
        )}
        {note.timestamp && (
          <span className="text-[10px]" style={{ color: 'var(--aegis-muted)', marginLeft: 'auto' }}>
            {formatRelativeTime(note.timestamp)}
          </span>
        )}
        {/* Add to investigation */}
        {!linkedInv && openInvs.length > 0 && (
          <div className="relative">
            <button
              onClick={() => setShowInvPicker(!showInvPicker)}
              title="Add to investigation"
              style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--aegis-muted)', padding: 2 }}
            >
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                   strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z" />
                <path d="M14 2v6h6" /><path d="M12 18v-6" /><path d="M9 15h6" />
              </svg>
            </button>
            {showInvPicker && (
              <div className="absolute right-0 top-full mt-1 z-50 rounded border shadow-lg"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', minWidth: 180 }}>
                {openInvs.map(inv => (
                  <button key={inv.id}
                    onClick={async () => {
                      await addItemToInvestigation(inv.id, {
                        item_type: 'alert', item_id: note.id,
                        item_label: note.title || note.note?.slice(0, 40) || 'Note',
                        gather_correlations: false,
                      })
                      setShowInvPicker(false)
                    }}
                    className="w-full text-left px-3 py-1.5 text-[10px] border-b"
                    style={{ borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)', background: 'transparent', cursor: 'pointer' }}
                    onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg2)'}
                    onMouseLeave={e => e.currentTarget.style.background = 'transparent'}>
                    {inv.title}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
        <button
          onClick={handleDelete}
          title="Delete note"
          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--aegis-muted)', padding: 2 }}
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M3 6h18" /><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
            <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
          </svg>
        </button>
      </div>
      {/* Body */}
      <div className="text-xs" style={{ color: 'var(--aegis-text)', lineHeight: 1.4, whiteSpace: 'pre-wrap' }}>
        {note.note || note.text || note.content || ''}
      </div>
    </div>
  )
}

/** Slide-out Notes panel — shows existing notes + compose form, with investigation integration */
export function NotesPanel() {
  const open = useUIStore(s => s.notesPanelOpen)
  const close = useUIStore(s => s.setNotesPanelOpen)
  const notes = useEventStore(s => s.notes)
  const investigations = useEventStore(s => s.investigations)
  const ref = useRef(null)
  const [scopeInvId, setScopeInvId] = useState('')
  const [showNewInv, setShowNewInv] = useState(false)
  const [newInvTitle, setNewInvTitle] = useState('')

  useEffect(() => {
    if (!open) return
    const handler = (e) => { if (e.key === 'Escape') close(false) }
    document.addEventListener('keydown', handler)
    return () => document.removeEventListener('keydown', handler)
  }, [open, close])

  if (!open) return null

  const openInvs = investigations.filter(i => i.status !== 'closed')

  // Sort notes newest first, optionally filter by investigation scope
  let sorted = [...notes].sort((a, b) => {
    const ta = new Date(a.timestamp || 0).getTime()
    const tb = new Date(b.timestamp || 0).getTime()
    return tb - ta
  })
  if (scopeInvId) {
    sorted = sorted.filter(n => n.investigation_id === scopeInvId)
  }

  const handleCreateInv = async () => {
    if (!newInvTitle.trim()) return
    const id = await createInvestigation({ title: newInvTitle, severity: 'medium' })
    if (id) {
      setScopeInvId(id)
      setShowNewInv(false)
      setNewInvTitle('')
    }
  }

  return (
    <div className="side-panel-overlay" ref={ref}>
      <div className="side-panel-header">
        <span>Notes ({sorted.length})</span>
        <button onClick={() => close(false)}
                style={{ background: 'none', border: 'none', color: 'var(--aegis-muted)', cursor: 'pointer' }}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M18 6 6 18" /><path d="M6 6l12 12" />
          </svg>
        </button>
      </div>

      {/* Investigation scope bar */}
      <div className="px-3 py-2 flex items-center gap-1 flex-wrap"
           style={{ borderBottom: '1px solid var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
        <button onClick={() => setScopeInvId('')}
          className="px-2 py-0.5 rounded text-[10px] font-medium"
          style={{
            background: !scopeInvId ? 'var(--aegis-accent)' : 'transparent',
            color: !scopeInvId ? '#fff' : 'var(--aegis-muted)',
            border: 'none', cursor: 'pointer',
          }}>
          All
        </button>
        {openInvs.map(inv => (
          <button key={inv.id} onClick={() => setScopeInvId(inv.id)}
            className="px-2 py-0.5 rounded text-[10px] font-medium"
            style={{
              background: scopeInvId === inv.id ? 'var(--aegis-accent)' : 'transparent',
              color: scopeInvId === inv.id ? '#fff' : 'var(--aegis-muted)',
              border: 'none', cursor: 'pointer',
            }}>
            {inv.title}
          </button>
        ))}
        <button onClick={() => setShowNewInv(!showNewInv)}
          className="px-2 py-0.5 rounded text-[10px] font-medium"
          style={{ background: 'transparent', color: 'var(--aegis-accent)', border: '1px dashed var(--aegis-accent)', cursor: 'pointer' }}>
          + Investigation
        </button>
      </div>

      {/* Quick-create investigation */}
      {showNewInv && (
        <div className="px-3 py-2 flex items-center gap-1"
             style={{ borderBottom: '1px solid var(--aegis-border)' }}>
          <input
            value={newInvTitle} onChange={e => setNewInvTitle(e.target.value)}
            placeholder="Investigation title..."
            className="flex-1 px-2 py-1 text-[11px] rounded border outline-none"
            style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
            autoFocus
            onKeyDown={e => { if (e.key === 'Enter') handleCreateInv() }}
          />
          <button onClick={handleCreateInv}
            className="px-2 py-1 text-[10px] rounded font-medium"
            style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
            Create
          </button>
        </div>
      )}

      {/* Compose new note at top */}
      <div style={{ borderBottom: '1px solid var(--aegis-border)' }}>
        <NoteCompose investigationId={scopeInvId} />
      </div>

      {/* Existing notes list */}
      <div className="side-panel-body">
        {sorted.length === 0 ? (
          <div className="px-4 py-8 text-center text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
            {scopeInvId ? 'No notes for this investigation yet.' : 'No notes yet. Add one above.'}
          </div>
        ) : (
          sorted.map((note) => <NoteRow key={note.id} note={note} investigations={investigations} />)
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
