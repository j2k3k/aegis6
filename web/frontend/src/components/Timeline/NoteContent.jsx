import { IconEdit, IconX } from '../Icons'
import { formatRelativeTime, formatTime } from './EventCardUtils'

export function NoteContent({
  event,
  editing,
  editText,
  setEditText,
  hovered,
  onEdit,
  onSave,
  onCancel,
  onDelete,
}) {
  return (
    <>
      <div className="flex items-center gap-1.5 mb-0.5">
        <span className="font-bold text-[10px]" style={{ color: 'var(--aegis-success)' }}>
          {event.operator || 'Anonymous'}
        </span>
        <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}
              title={formatTime(event.timestamp)}>
          {formatRelativeTime(event.timestamp)}
        </span>
        {event.tag && (
          <span className="px-1 rounded text-[9px] font-medium"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-accent)' }}>
            {event.tag}
          </span>
        )}
        {event.mission && (
          <span className="text-[9px] px-1 rounded"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
            {event.mission}
          </span>
        )}
      </div>
      {editing ? (
        <div className="flex flex-col gap-1">
          <textarea
            aria-label="Edit note"
            value={editText}
            onChange={e => setEditText(e.target.value)}
            className="w-full px-2 py-1 text-xs rounded border outline-none resize-none"
            style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
            rows={2}
            autoFocus
            onKeyDown={e => {
              if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) onSave()
              if (e.key === 'Escape') onCancel()
            }}
          />
          <div className="flex gap-1">
            <button onClick={onSave}
                    className="px-2 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
              Save
            </button>
            <button onClick={onCancel}
                    className="px-2 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: 'var(--aegis-bg)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="flex items-start gap-1">
          <span className="flex-1" style={{ color: 'var(--aegis-text)' }}>{event.note}</span>
          <div className="flex items-center gap-0.5 shrink-0"
               style={{ opacity: hovered ? 1 : 0, transition: 'opacity 0.15s' }}>
            <button onClick={(e) => { e.stopPropagation(); onEdit() }}
                    className="px-1.5 py-0.5 rounded text-[9px] flex items-center"
                    style={{ color: 'var(--aegis-text)', background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}
                    title="Edit note">
              <IconEdit size={12} />
            </button>
            <button onClick={(e) => { e.stopPropagation(); onDelete() }}
                    className="px-1.5 py-0.5 rounded text-[9px] flex items-center"
                    style={{ color: 'var(--aegis-danger)', background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}
                    title="Delete note">
              <IconX size={12} />
            </button>
          </div>
        </div>
      )}
    </>
  )
}
