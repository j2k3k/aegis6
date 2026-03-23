import { useState, useCallback } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { ContextMenu } from '../ContextMenu'
import { showToast } from '../ActionToast'

const TYPE_STYLES = {
  alert: { border: 'var(--aegis-danger)', icon: '▲', badge: 'ALERT' },
  rule: { border: 'var(--aegis-warning)', icon: '◎', badge: 'RULE' },
  ai: { border: 'var(--aegis-purple)', icon: '◆', badge: 'AI' },
  note: { border: 'var(--aegis-success)', icon: '●', badge: 'NOTE' },
  p2p: { border: 'var(--aegis-muted)', icon: '⇌', badge: 'P2P' },
}

function formatTime(ts) {
  if (!ts) return ''
  try {
    const d = new Date(ts)
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch {
    return String(ts).slice(11, 19)
  }
}

function formatRelativeTime(ts) {
  if (!ts) return ''
  try {
    const now = Date.now()
    const d = new Date(ts).getTime()
    const diffSec = Math.floor((now - d) / 1000)
    if (diffSec < 5) return 'just now'
    if (diffSec < 60) return `${diffSec}s ago`
    const diffMin = Math.floor(diffSec / 60)
    if (diffMin < 60) return `${diffMin}m ago`
    const diffHr = Math.floor(diffMin / 60)
    if (diffHr < 24) return `${diffHr}h ago`
    const diffDay = Math.floor(diffHr / 24)
    return `${diffDay}d ago`
  } catch {
    return ''
  }
}

function MacLabel({ mac, vendor, onClick }) {
  if (!mac) return null
  const v = vendor && vendor !== 'Unknown' ? vendor : null
  return (
    <span className="font-mono text-[10px] cursor-pointer hover:underline"
          style={{ color: 'var(--aegis-accent)' }}
          onClick={() => onClick(mac)}>
      {mac}{v && <span style={{ color: 'var(--aegis-muted)', fontFamily: 'inherit' }}> ({v})</span>}
    </span>
  )
}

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

  // --- Alert context menu ---
  const getAlertMenuItems = useCallback(() => {
    const bssid = event.bssid
    return [
      { label: 'View Device', icon: '◎', onClick: () => { selectDevice(bssid); setSelectedMacFilter(bssid) }, disabled: !bssid },
      { label: 'Filter by MAC', icon: '⊳', onClick: () => setSelectedMacFilter(bssid), disabled: !bssid },
      { divider: true },
      { label: 'Authorize Device', icon: '✓', onClick: () => { toggleAuthorize(bssid); showToast('Device authorized') }, disabled: !bssid },
      { label: 'Mute SSID', icon: '♩', onClick: () => {
        const ssid = event.ssid || event.details?.match?.(/SSID[:\s]+(\S+)/)?.[1]
        if (ssid) { toggleMuteSsid(ssid); showToast(`Muted ${ssid}`) }
        else showToast('No SSID to mute', 'warning')
      }},
      { label: 'Resolve Alert', icon: '✓', onClick: async () => {
        try {
          const id = event.alert_id || event.id
          if (!id) { showToast('No alert ID', 'warning'); return }
          const res = await fetch(`/api/alerts/live/${id}/resolve`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ resolution: 'operator_resolved' }),
          })
          if (res.ok) showToast('Alert resolved')
          else showToast('Could not resolve', 'warning')
        } catch { showToast('Failed to resolve', 'error') }
      }},
      { label: 'Copy MAC', icon: '⎘', onClick: () => { navigator.clipboard?.writeText(bssid); showToast('MAC copied') }, disabled: !bssid },
    ]
  }, [event, selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid])

  // --- Note context menu ---
  const getNoteMenuItems = useCallback(() => [
    { label: 'Edit Note', icon: '✎', onClick: handleEditNote },
    { label: 'Delete Note', icon: '✕', danger: true, onClick: handleDeleteNote },
    { divider: true },
    { label: 'Copy Text', icon: '⎘', onClick: () => { navigator.clipboard?.writeText(event.note); showToast('Copied') } },
  ], [handleEditNote, handleDeleteNote, event.note])

  const getMenuItems = useCallback(() => {
    if (event.eventType === 'alert') return getAlertMenuItems()
    if (event.eventType === 'note') return getNoteMenuItems()
    return [
      { label: 'Copy Details', icon: '⎘', onClick: () => {
        const text = event.finding || event.note || event.details || JSON.stringify(event)
        navigator.clipboard?.writeText(text)
        showToast('Copied')
      }},
    ]
  }, [event, getAlertMenuItems, getNoteMenuItems])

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
                  value={editText}
                  onChange={e => setEditText(e.target.value)}
                  className="w-full px-2 py-1 text-xs rounded border outline-none resize-none"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
                  rows={2}
                  autoFocus
                  onKeyDown={e => {
                    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) handleSaveNote()
                    if (e.key === 'Escape') setEditing(false)
                  }}
                />
                <div className="flex gap-1">
                  <button onClick={handleSaveNote}
                          className="px-2 py-0.5 rounded text-[10px] font-medium"
                          style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
                    Save
                  </button>
                  <button onClick={() => setEditing(false)}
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
                  <button onClick={(e) => { e.stopPropagation(); handleEditNote() }}
                          className="px-1.5 py-0.5 rounded text-[9px]"
                          style={{ color: 'var(--aegis-text)', background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}
                          title="Edit note">
                    ✎
                  </button>
                  <button onClick={(e) => { e.stopPropagation(); handleDeleteNote() }}
                          className="px-1.5 py-0.5 rounded text-[9px]"
                          style={{ color: 'var(--aegis-danger)', background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}
                          title="Delete note">
                    ✕
                  </button>
                </div>
              </div>
            )}
          </>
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
          items={getMenuItems()}
        />
      )}
    </div>
  )
}
