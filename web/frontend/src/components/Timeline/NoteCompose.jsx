import { useState } from 'react'
import { useSystemStore } from '../../stores/systemStore'
import { showToast } from '../ActionToast'

const NOTE_TAGS = ['observation', 'threat', 'action', 'follow-up']

const TAG_COLORS = {
  observation: 'var(--aegis-accent)',
  threat: 'var(--aegis-danger)',
  action: 'var(--aegis-warning)',
  'follow-up': 'var(--aegis-success)',
}

export function NoteCompose() {
  const operator = useSystemStore(s => s.operator)
  const [note, setNote] = useState('')
  const [tag, setTag] = useState('')
  const [expanded, setExpanded] = useState(false)
  const [saving, setSaving] = useState(false)

  const handleSave = async () => {
    if (!note.trim()) return
    setSaving(true)
    try {
      const res = await fetch('/api/notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: note.trim(), operator, tag }),
      })
      if (res.ok) {
        setNote('')
        setTag('')
        setExpanded(false)
        showToast('Note saved')
      } else {
        showToast('Failed to save note', 'error')
      }
    } catch (err) {
      console.error('[NoteCompose] post note failed:', err.message)
      showToast('Failed to save note', 'error')
    }
    setSaving(false)
  }

  if (!expanded) {
    return (
      <div className="px-3 py-1 border-b shrink-0 cursor-pointer"
           style={{ borderColor: 'var(--aegis-border)' }}
           onClick={() => setExpanded(true)}>
        <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          + Add note{operator ? ` as ${operator}` : '...'}
        </span>
      </div>
    )
  }

  return (
    <div className="px-3 py-2 border-b shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
      {/* Operator label */}
      {operator && (
        <div className="text-[10px] mb-1" style={{ color: 'var(--aegis-muted)' }}>
          Posting as <span className="font-bold" style={{ color: 'var(--aegis-success)' }}>{operator}</span>
        </div>
      )}
      <div className="flex items-start gap-2">
        <div className="flex-1">
          <textarea
            value={note}
            onChange={e => setNote(e.target.value)}
            placeholder="Add mission note..."
            rows={2}
            autoFocus
            className="w-full px-2 py-1 text-xs rounded border outline-none resize-none"
            style={{
              background: 'var(--aegis-bg)',
              borderColor: 'var(--aegis-border)',
              color: 'var(--aegis-text)',
            }}
            onKeyDown={e => {
              if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) handleSave()
              if (e.key === 'Escape') { setExpanded(false); setNote(''); setTag('') }
            }}
          />
          {/* Tag chips */}
          <div className="flex items-center gap-1 mt-1">
            <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>Tag:</span>
            {NOTE_TAGS.map(t => (
              <button
                key={t}
                onClick={() => setTag(tag === t ? '' : t)}
                className="px-1.5 py-0.5 rounded text-[9px] font-medium cursor-pointer"
                style={{
                  background: tag === t ? (TAG_COLORS[t] || 'var(--aegis-accent)') : 'var(--aegis-bg)',
                  color: tag === t ? '#fff' : 'var(--aegis-muted)',
                  border: `1px solid ${tag === t ? 'transparent' : 'var(--aegis-border)'}`,
                }}>
                {t}
              </button>
            ))}
          </div>
        </div>
        <div className="flex flex-col gap-1 mt-1 shrink-0">
          <button onClick={handleSave} disabled={saving || !note.trim()}
                  className="px-3 py-1 text-xs rounded font-medium"
                  style={{
                    background: note.trim() ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                    color: note.trim() ? '#fff' : 'var(--aegis-muted)',
                    cursor: note.trim() ? 'pointer' : 'default',
                  }}>
            {saving ? '...' : 'Save'}
          </button>
          <button onClick={() => { setExpanded(false); setNote(''); setTag('') }}
                  className="px-3 py-1 text-xs rounded font-medium"
                  style={{
                    background: 'var(--aegis-bg)',
                    color: 'var(--aegis-muted)',
                    border: '1px solid var(--aegis-border)',
                  }}>
            Cancel
          </button>
        </div>
      </div>
      <div className="text-[9px] mt-1" style={{ color: 'var(--aegis-border)' }}>
        Ctrl+Enter to save · Esc to cancel
      </div>
    </div>
  )
}
