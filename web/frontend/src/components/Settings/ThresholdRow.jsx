import { useState } from 'react'
import { IconCheck, IconX } from '../Icons'

const SOURCE_BADGE = {
  user:                  { label: 'USER',     bg: 'var(--aegis-accent)',  tip: 'Manually set — won\'t be auto-adjusted' },
  'environment+baseline':{ label: 'ENV+BASE', bg: 'var(--aegis-success)', tip: 'Scaled by environment and baseline' },
  environment:           { label: 'ENV',      bg: 'var(--aegis-warning)', tip: 'Scaled by deployment environment' },
  default:               { label: 'DEFAULT',  bg: 'var(--aegis-muted)',   tip: 'Code default — no scaling applied' },
  unknown:               { label: '?',        bg: 'var(--aegis-muted)',   tip: 'Source unknown' },
}

export function Badge({ source }) {
  const s = SOURCE_BADGE[source] || SOURCE_BADGE.unknown
  return (
    <span title={s.tip} style={{
      display: 'inline-block', padding: '1px 5px', borderRadius: 4,
      fontSize: 9, fontWeight: 700, letterSpacing: '0.5px',
      background: s.bg, color: 'var(--aegis-on-color)', opacity: 0.9,
      cursor: 'default',
    }}>
      {s.label}
    </span>
  )
}

export function ThresholdRow({ t, onOverride, onReset }) {
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState('')
  const [saving, setSaving] = useState(false)
  const changed = t.effective !== t.default

  const startEdit = () => {
    setDraft(String(t.effective))
    setEditing(true)
  }

  const save = async () => {
    setSaving(true)
    const num = t.effective === Math.floor(t.effective) ? parseInt(draft) : parseFloat(draft)
    if (isNaN(num)) { setSaving(false); return }
    await onOverride(t.key, num)
    setEditing(false)
    setSaving(false)
  }

  const cancel = () => { setEditing(false) }

  const reset = async () => {
    setSaving(true)
    await onReset(t.key)
    setSaving(false)
  }

  return (
    <div style={{
      display: 'flex', alignItems: 'center', gap: 6,
      padding: '4px 8px', borderBottom: '1px solid var(--aegis-border)',
      opacity: saving ? 0.5 : 1,
    }}>
      {/* Key name */}
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 10, color: 'var(--aegis-text)', fontFamily: 'monospace', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}
             title={t.key}>
          {t.key}
        </div>
      </div>

      {/* Value */}
      <div style={{ width: 80, textAlign: 'right', flexShrink: 0 }}>
        {editing ? (
          <div style={{ display: 'flex', gap: 2, justifyContent: 'flex-end' }}>
            <input aria-label={`Edit ${name} threshold`}
                   value={draft} onChange={e => setDraft(e.target.value)}
                   onKeyDown={e => { if (e.key === 'Enter') save(); if (e.key === 'Escape') cancel() }}
                   autoFocus
                   style={{
                     width: 60, padding: '1px 4px', fontSize: 10,
                     background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)',
                     borderRadius: 4, color: 'var(--aegis-text)', textAlign: 'right',
                     outline: 'none', fontFamily: 'monospace',
                   }} />
            <button onClick={save} style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 0, display: 'flex', alignItems: 'center' }}>
              <IconCheck size={12} style={{ color: 'var(--aegis-success)' }} />
            </button>
            <button onClick={cancel} style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 0, display: 'flex', alignItems: 'center' }}>
              <IconX size={12} style={{ color: 'var(--aegis-muted)' }} />
            </button>
          </div>
        ) : (
          <span role="button"
                tabIndex={0}
                onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); startEdit() } }}
                onClick={startEdit} title="Click to override"
                style={{
                  fontSize: 10, fontFamily: 'monospace', cursor: 'pointer',
                  color: changed ? 'var(--aegis-accent)' : 'var(--aegis-text)',
                  fontWeight: changed ? 600 : 400,
                }}>
            {typeof t.effective === 'number'
              ? (Number.isInteger(t.effective) ? t.effective : t.effective.toFixed(2))
              : String(t.effective)}
          </span>
        )}
      </div>

      {/* Default */}
      {changed && (
        <div style={{ width: 50, textAlign: 'right', fontSize: 9, color: 'var(--aegis-muted)', fontFamily: 'monospace', flexShrink: 0 }}
             title="Code default">
          ({typeof t.default === 'number'
            ? (Number.isInteger(t.default) ? t.default : t.default.toFixed(2))
            : String(t.default)})
        </div>
      )}
      {!changed && <div style={{ width: 50, flexShrink: 0 }} />}

      {/* Badge */}
      <div style={{ width: 60, flexShrink: 0, textAlign: 'center' }}>
        <Badge source={t.source} />
      </div>

      {/* Reset */}
      <div style={{ width: 20, flexShrink: 0, textAlign: 'center' }}>
        {t.source === 'user' && (
          <button onClick={reset} title="Reset to computed value"
                  style={{ fontSize: 10, color: 'var(--aegis-muted)', background: 'none', border: 'none', cursor: 'pointer', padding: 0 }}>
            ↺
          </button>
        )}
      </div>
    </div>
  )
}
