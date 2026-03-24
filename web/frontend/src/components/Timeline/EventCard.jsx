import { useState, useCallback } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { showToast } from '../ActionToast'
import { ContextMenu } from '../ContextMenu'
import { TYPE_STYLES, formatTime, formatRelativeTime, MacLabel } from './EventCardUtils'
import { NoteContent } from './NoteContent'
import { getMenuItems } from './EventCardMenus'

export function EventCard({ event }) {
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)

  const [ctxMenu, setCtxMenu] = useState(null)
  const [editing, setEditing] = useState(false)
  const [editText, setEditText] = useState('')
  const [deleted, setDeleted] = useState(false)
  const [hovered, setHovered] = useState(false)

  const style = TYPE_STYLES[event.eventType] || TYPE_STYLES.alert

  const handleMacClick = (mac) => {
    if (!mac) return
    selectDevice(mac)
    setSelectedMacFilter(mac)
  }

  const handleContextMenu = useCallback((e) => {
    e.preventDefault()
    e.stopPropagation()
    setCtxMenu({ x: e.clientX, y: e.clientY })
  }, [])

  // --- Note actions ---
  const handleEditNote = useCallback(() => {
    setEditText(event.note || '')
    setEditing(true)
  }, [event.note])

  const handleSaveNote = useCallback(async () => {
    if (!editText.trim()) return
    try {
      const res = await fetch(`/api/notes/${event.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: editText.trim() }),
      })
      if (res.ok) {
        showToast('Note updated')
        setEditing(false)
      }
    } catch { showToast('Failed to update note', 'error') }
  }, [event.id, editText])

  const handleDeleteNote = useCallback(async () => {
    try {
      const res = await fetch(`/api/notes/${event.id}`, { method: 'DELETE' })
      if (res.ok) {
        setDeleted(true)
        showToast('Note deleted — click Undo to restore', 'warning')
      }
    } catch { showToast('Failed to delete note', 'error') }
  }, [event.id])

  const handleRestoreNote = useCallback(async () => {
    try {
      const res = await fetch(`/api/notes/${event.id}/restore`, { method: 'POST' })
      if (res.ok) {
        setDeleted(false)
        showToast('Note restored')
      }
    } catch { showToast('Failed to restore note', 'error') }
  }, [event.id])


  const handleMenuItems = useCallback(() => {
    return getMenuItems({
      event,
      selectDevice,
      setSelectedMacFilter,
      toggleAuthorize,
      toggleMuteSsid,
      onEdit: handleEditNote,
      onDelete: handleDeleteNote,
    })
  }, [event, selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid, handleEditNote, handleDeleteNote])

  // Deleted note — show undo bar
  if (deleted) {
    return (
      <div className="flex items-center gap-2 text-xs px-3 py-2"
           style={{ borderLeft: '3px solid var(--aegis-border)', borderBottom: '1px solid var(--aegis-border)', opacity: 0.6 }}>
        <span style={{ color: 'var(--aegis-muted)', fontStyle: 'italic' }}>Note deleted</span>
        <button onClick={handleRestoreNote}
                className="px-2 py-0.5 rounded text-[10px] font-medium"
                style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
          Undo
        </button>
      </div>
    )
  }

  return (
    <div className="flex text-xs px-3 py-2"
         style={{ borderLeft: `3px solid ${style.border}`, borderBottom: '1px solid var(--aegis-border)' }}
         onContextMenu={handleContextMenu}
         onMouseEnter={() => setHovered(true)}
         onMouseLeave={() => setHovered(false)}>
      {/* Icon */}
      <div className="shrink-0 w-5 pt-0.5 text-center" style={{ color: style.border }}>
        {style.icon}
      </div>

      {/* Content */}
      <div className="flex-1 min-w-0 ml-1.5">
        <div className="flex items-center gap-1.5 mb-0.5">
          <span className="px-1 py-0 rounded text-[9px] font-bold uppercase"
                style={{ background: style.border, color: '#fff' }}>
            {style.badge}
          </span>
          <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
            {formatTime(event.timestamp || event.sortTime)}
          </span>
        </div>

        {event.eventType === 'alert' && (
          <>
            <div className="flex items-center gap-1.5">
              <span className="font-medium" style={{ color: 'var(--aegis-danger)' }}>{event.anomaly_type}</span>
              {event.severity && (
                <span className="px-1 rounded text-[9px]"
                      style={{
                        background: event.severity === 'CRITICAL' || event.severity >= 4 ? 'var(--aegis-danger)' : 'var(--aegis-warning)',
                        color: '#fff',
                      }}>
                  {typeof event.severity === 'string' ? event.severity : `SEV ${event.severity}`}
                </span>
              )}
            </div>
            <MacLabel mac={event.bssid} vendor={event.vendor} onClick={handleMacClick} />
            {event.details && (
              <div className="mt-0.5" style={{ color: 'var(--aegis-muted)', wordBreak: 'break-word' }}>{event.details}</div>
            )}
          </>
        )}

        {event.eventType === 'ai' && (
          <div style={{ color: 'var(--aegis-text)' }}>
            {event.finding || event.text || event.details || JSON.stringify(event).substring(0, 120)}
          </div>
        )}

        {event.eventType === 'note' && (
          <NoteContent
            event={event}
            editing={editing}
            editText={editText}
            setEditText={setEditText}
            hovered={hovered}
            onEdit={handleEditNote}
            onSave={handleSaveNote}
            onCancel={() => setEditing(false)}
            onDelete={handleDeleteNote}
          />
        )}

        {event.eventType === 'p2p' && (
          <div className="flex items-center gap-1 flex-wrap">
            <MacLabel mac={event.device_a} vendor={event.vendor_a} onClick={handleMacClick} />
            <span style={{ color: 'var(--aegis-muted)' }}>⇌</span>
            <MacLabel mac={event.device_b} vendor={event.vendor_b} onClick={handleMacClick} />
            {event.action_type && (
              <span className="px-1 rounded text-[9px]" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                {event.action_type}
              </span>
            )}
            {event.duration_sec != null && (
              <span style={{ color: 'var(--aegis-muted)' }}>{event.duration_sec}s</span>
            )}
          </div>
        )}
      </div>

      {/* Context Menu */}
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          onClose={() => setCtxMenu(null)}
          items={handleMenuItems()}
        />
      )}
    </div>
  )
}
