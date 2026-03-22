import { useState } from 'react'
import { useSystemStore } from '../../stores/systemStore'

export function NoteCompose() {
  const operator = useSystemStore(s => s.operator)
  const [note, setNote] = useState('')
  const [expanded, setExpanded] = useState(false)
  const [saving, setSaving] = useState(false)

  const handleSave = async () => {
    if (!note.trim()) return
    setSaving(true)
    try {
      await fetch('/api/notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: note.trim(), operator }),
      })
      setNote('')
      setExpanded(false)
    } catch (err) {
      console.error('[NoteCompose] post note failed:', err.message)
    }
    setSaving(false)
  }

  if (!expanded) {
    return (
      <div className="px-3 py-1 border-b shrink-0 cursor-pointer"
           style={{ borderColor: 'var(--aegis-border)' }}
           onClick={() => setExpanded(true)}>
        <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          + Add note...
        </span>
      </div>
    )
  }

  return (
    <div className="px-3 py-2 border-b shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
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
              if (e.key === 'Escape') { setExpanded(false); setNote('') }
            }}
          />
        </div>
        <button onClick={handleSave} disabled={saving || !note.trim()}
                className="px-3 py-1 text-xs rounded font-medium mt-1 shrink-0"
                style={{
                  background: note.trim() ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                  color: note.trim() ? '#fff' : 'var(--aegis-muted)',
                  cursor: note.trim() ? 'pointer' : 'default',
                }}>
          {saving ? '...' : 'Save'}
        </button>
      </div>
    </div>
  )
}
