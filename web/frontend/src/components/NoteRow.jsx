import { useState, useCallback } from 'react'
import { deleteNote, restoreNote } from '../hooks/useNoteActions'
import { addItemToInvestigation } from '../hooks/useInvestigationActions'
import { formatRelativeTime } from '../utils/formatTime'

const TAG_COLORS = {
  observation: 'var(--aegis-accent)',
  threat: 'var(--aegis-danger)',
  action: 'var(--aegis-warning)',
  'follow-up': 'var(--aegis-success)',
}

/** Single note row with delete + investigation link */
export function NoteRow({ note, investigations }) {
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
                   strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z" />
                <path d="M14 2v6h6" /><path d="M12 18v-6" /><path d="M9 15h6" />
              </svg>
            </button>
            {showInvPicker && (
              <div className="absolute right-0 top-full mt-1 z-50 rounded border"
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
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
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
